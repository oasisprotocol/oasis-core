//! Secure channel session.
use std::{collections::HashSet, io::Write, mem, sync::Arc};

use anyhow::Result;
use num_derive::FromPrimitive;
use num_traits::FromPrimitive;
use thiserror::Error;
use zeroize::Zeroizing;

use super::types::Message;
use crate::{
    common::{
        crypto::signature::{self, PublicKey, Signature, Signer},
        namespace::Namespace,
        sgx::{ias, EnclaveIdentity, Quote, QuotePolicy},
    },
    consensus::{
        registry::{EndorsedCapabilityTEE, VerifiedAttestation, VerifiedEndorsedCapabilityTEE},
        state::registry::ImmutableState as RegistryState,
        verifier::Verifier,
    },
    identity::Identity,
};

mod hfs;
#[cfg(test)]
mod test;

/// Every session starts with this handshake, whose payload may carry one alternative.
const BASE_PROTOCOL: Protocol = Protocol::Xx25519ChaChaPolySha256;
/// RAK signature session binding context.
const RAK_SESSION_BINDING_CONTEXT: [u8; 8] = *b"EkRakRpc";

/// Session-related error.
#[derive(Error, Debug)]
enum SessionError {
    #[error("invalid input")]
    InvalidInput,
    #[error("invalid state")]
    InvalidState,
    #[error("session closed")]
    Closed,
    #[error("mismatched enclave identity")]
    MismatchedEnclaveIdentity,
    #[error("missing quote policy")]
    MissingQuotePolicy,
    #[error("remote node not set")]
    NodeNotSet,
    #[error("remote node already set")]
    NodeAlreadySet,
    #[error("remote node not registered")]
    NodeNotRegistered,
    #[error("RAK not published in the consensus layer")]
    RAKNotFound,
    #[error("runtime id not set")]
    RuntimeNotSet,
}

/// Stable identifiers for Noise suites with the XX message and RAK binding flow.
/// Never renumber or reuse an identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, FromPrimitive)]
#[non_exhaustive]
#[repr(u8)]
pub enum Protocol {
    /// `Noise_XX_25519_ChaChaPoly_SHA256`. Implicit; never sent as an offer.
    Xx25519ChaChaPolySha256 = 0x00,
    /// `Noise_XXhfs_25519+MLKEM1024_ChaChaPoly_SHA256`.
    XxHfs25519MlKem1024ChaChaPolySha256 = 0x01,
}

impl Protocol {
    fn builder<'a>(self) -> Result<snow::Builder<'a>, snow::Error> {
        match self {
            Self::Xx25519ChaChaPolySha256 => "Noise_XX_25519_ChaChaPoly_SHA256"
                .parse()
                .map(snow::Builder::new),
            Self::XxHfs25519MlKem1024ChaChaPolySha256 => hfs::builder(),
        }
    }
}

/// Which Noise protocols to offer and accept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolPolicy {
    /// Offer this protocol with XX fallback. Responders accept any supported protocol.
    Prefer(Protocol),
    /// Establish sessions only with this protocol. XX-only responders ignore offers.
    Require(Protocol),
}

impl Default for ProtocolPolicy {
    fn default() -> Self {
        Self::Prefer(Protocol::XxHfs25519MlKem1024ChaChaPolySha256)
    }
}

impl ProtocolPolicy {
    fn allows(self, protocol: Protocol) -> bool {
        match self {
            Self::Prefer(_) => true,
            Self::Require(required) => protocol == required,
        }
    }
}

/// Information about a session.
pub struct SessionInfo {
    /// RAK binding.
    pub rak_binding: RAKBinding,
    /// Verified TEE remote attestation.
    pub verified_attestation: VerifiedAttestation,
    /// Identifier of the node that endorsed the TEE.
    pub endorsed_by: Option<PublicKey>,
}

struct Handshake {
    protocol: Protocol,
    // With hfs enabled snow reserves a large KEM buffer, even for legacy handshakes.
    state: Box<snow::HandshakeState>,
    local_static_pub: Vec<u8>,
}

impl Handshake {
    fn new(protocol: Protocol, initiator: bool) -> Result<Self> {
        let mut builder = protocol.builder()?;
        // Bind the offer ID to the embedded handshake. The original XX prologue stays empty.
        let id = [protocol as u8];
        if protocol != BASE_PROTOCOL {
            builder = builder.prologue(&id)?;
        }
        let keypair = builder.generate_keypair()?;
        let private = Zeroizing::new(keypair.private);
        let builder = builder.local_private_key(&private)?;
        let state = if initiator {
            builder.build_initiator()?
        } else {
            builder.build_responder()?
        };
        Ok(Self {
            protocol,
            state: Box::new(state),
            local_static_pub: keypair.public,
        })
    }

    fn write_offer(
        mut self,
        policy: ProtocolPolicy,
        buf: &mut [u8],
    ) -> Result<(Self, Option<Self>, usize)> {
        let protocol = match policy {
            ProtocolPolicy::Prefer(p) | ProtocolPolicy::Require(p) => p,
        };
        if protocol == BASE_PROTOCOL {
            let len = self.state.write_message(&[], buf)?;
            return Ok((self, None, len));
        }

        // Use independent keys and pass the entire offer through XX so that stripping it
        // invalidates even a response using the base protocol.
        let mut offered = Self::new(protocol, true)?;
        let len = offered.state.write_message(&[], buf)?;
        let offer = [&[protocol as u8], &buf[..len]].concat();
        let len = self.state.write_message(&offer, buf)?;
        let fallback = policy.allows(BASE_PROTOCOL).then_some(self);
        Ok((offered, fallback, len))
    }

    fn read_offer(mut self, policy: ProtocolPolicy, data: &[u8], buf: &mut [u8]) -> Result<Self> {
        let len = self.state.read_message(data, buf)?;
        if policy == ProtocolPolicy::Require(BASE_PROTOCOL)
            || (len == 0 && policy.allows(BASE_PROTOCOL))
        {
            return Ok(self);
        }

        // An offer is exactly one non-base protocol ID and its first message, with no
        // nested payload. Unknown or malformed offers must not trigger fallback.
        let (&id, first) = buf[..len].split_first().ok_or(SessionError::InvalidInput)?;
        let protocol = Protocol::from_u8(id).ok_or(SessionError::InvalidInput)?;
        if protocol == BASE_PROTOCOL || !policy.allows(protocol) {
            return Err(SessionError::InvalidInput.into());
        }
        let mut offered = Self::new(protocol, false)?;
        offered.state.read_message(first, &mut [])?;
        Ok(offered)
    }

    fn rak_binding(&self, cfg: &Config) -> Result<Vec<u8>> {
        let Some(identity) = &cfg.identity else {
            return Ok(vec![]);
        };
        let Some(quote) = identity.quote() else {
            return Ok(vec![]);
        };

        let binding = identity.sign(&RAK_SESSION_BINDING_CONTEXT, &self.local_static_pub)?;
        if cfg.use_endorsement {
            if let Some(ect) = identity.endorsed_capability_tee() {
                return Ok(cbor::to_vec(RAKBinding::V2 { ect, binding }));
            }
        }
        Ok(cbor::to_vec(RAKBinding::V1 {
            rak_pub: identity.public_rak(),
            binding,
            quote: (*quote).clone(),
        }))
    }
}

enum State {
    Handshake1(Handshake),
    Handshake2 {
        preferred: Handshake,
        fallback: Option<Handshake>,
    },
    Transport(snow::TransportState, Protocol),
    UnauthenticatedTransport(snow::TransportState),
    Closed,
}

/// An encrypted and authenticated RPC session.
pub struct Session {
    cfg: Config,
    remote_node: Option<signature::PublicKey>,
    info: Option<Arc<SessionInfo>>,
    state: State,
    buf: Vec<u8>,
}

impl Session {
    fn new(cfg: Config, initiator: bool) -> Result<Self> {
        Ok(Self {
            cfg,
            remote_node: None,
            info: None,
            state: State::Handshake1(Handshake::new(BASE_PROTOCOL, initiator)?),
            buf: vec![0u8; 65535],
        })
    }

    /// Process incoming data.
    ///
    /// In case the session is in transport mode the returned result will
    /// contained a parsed message. The `writer` will be used in case any
    /// protocol replies need to be generated.
    pub async fn process_data<W: Write>(
        &mut self,
        data: &[u8],
        mut writer: W,
    ) -> Result<Option<Message>> {
        // Replace the state with a closed state. In case processing fails for whatever
        // reason, this will cause the session to be torn down.
        match mem::replace(&mut self.state, State::Closed) {
            State::Handshake1(outer) => {
                let policy = self.cfg.protocol_policy;
                let (preferred, fallback, len) = if outer.state.is_initiator() {
                    if !data.is_empty() {
                        return Err(SessionError::InvalidInput.into());
                    }
                    outer.write_offer(policy, &mut self.buf)?
                } else {
                    let mut selected = outer.read_offer(policy, data, &mut self.buf)?;
                    // -> e, ee, [ekem1,] s, es
                    let binding = selected.rak_binding(&self.cfg)?;
                    let len = selected.state.write_message(&binding, &mut self.buf)?;
                    (selected, None, len)
                };
                writer.write_all(&self.buf[..len])?;
                self.state = State::Handshake2 {
                    preferred,
                    fallback,
                };
            }
            State::Handshake2 {
                mut preferred,
                fallback,
            } => {
                // An XX reply may be too short for the offered protocol or fail to authenticate.
                // Try only the same bytes, and commit to the protocol before verifying the RAK.
                let (mut selected, len) =
                    match (preferred.state.read_message(data, &mut self.buf), fallback) {
                        (Ok(len), _) => (preferred, len),
                        (Err(snow::Error::Input | snow::Error::Decrypt), Some(mut fallback)) => {
                            let len = fallback.state.read_message(data, &mut self.buf)?;
                            (fallback, len)
                        }
                        (Err(err), _) => return Err(err.into()),
                    };
                let remote_static = selected
                    .state
                    .get_remote_static()
                    .ok_or(SessionError::InvalidState)?;
                let auth_info = self
                    .verify_rak_binding(&self.buf[..len], remote_static)
                    .await;

                if selected.state.is_initiator() {
                    // -> s, se
                    let binding = selected.rak_binding(&self.cfg)?;
                    let len = selected.state.write_message(&binding, &mut self.buf)?;
                    writer.write_all(&self.buf[..len])?;
                }

                match auth_info {
                    Ok(auth_info) => {
                        self.info = auth_info;
                        self.state = State::Transport(
                            selected.state.into_transport_mode()?,
                            selected.protocol,
                        );
                    }
                    Err(_) if selected.state.is_initiator() => {
                        // There was an error authenticating the session and we are the initiator.
                        // Transition into unauthenticated transport state so we can notify the
                        // other side of the close.
                        self.state =
                            State::UnauthenticatedTransport(selected.state.into_transport_mode()?);
                    }
                    Err(err) => {
                        // There was an authentication error and we are not the initiator, abort.
                        return Err(err);
                    }
                }
            }
            State::Transport(mut state, protocol) => {
                // TODO: Restore session in case of errors.
                let len = state.read_message(data, &mut self.buf)?;
                let msg = cbor::from_slice(&self.buf[..len])?;

                self.state = State::Transport(state, protocol);
                return Ok(Some(msg));
            }
            State::Closed | State::UnauthenticatedTransport(_) => {
                return Err(SessionError::Closed.into());
            }
        }

        Ok(None)
    }

    /// Write message to session.
    ///
    /// The `writer` will be used for protocol message output which should
    /// be transmitted to the remote session counterpart.
    pub fn write_message<W: Write>(&mut self, msg: Message, mut writer: W) -> Result<()> {
        let state = match self.state {
            State::Transport(ref mut state, _) => state,
            State::UnauthenticatedTransport(ref mut state) if matches!(msg, Message::Close) => {
                state
            }
            _ => return Err(SessionError::InvalidState.into()),
        };

        let len = state.write_message(&cbor::to_vec(msg), &mut self.buf)?;
        writer.write_all(&self.buf[..len])?;

        Ok(())
    }

    /// Mark the session as closed.
    ///
    /// After the session is closed it can no longer be used to transmit
    /// or receive messages and any such use will result in an error.
    pub fn close(&mut self) {
        self.state = State::Closed;
    }

    async fn verify_rak_binding(
        &self,
        rak_binding: &[u8],
        remote_static: &[u8],
    ) -> Result<Option<Arc<SessionInfo>>> {
        if rak_binding.is_empty() {
            // If enclave identity verification is required and no RAK binding
            // has been provided, we must abort the session.
            if self.cfg.remote_enclaves.is_some() {
                return Err(SessionError::MismatchedEnclaveIdentity.into());
            }
            return Ok(None);
        }

        let policy = self
            .cfg
            .policy
            .as_ref()
            .ok_or(SessionError::MissingQuotePolicy)?;

        let rak_binding: RAKBinding = cbor::from_slice(rak_binding)?;
        let vect = rak_binding.verify(remote_static, &self.cfg.remote_enclaves, policy)?;

        // Verify node identity if verification is enabled.
        if self.cfg.consensus_verifier.is_some() {
            let rak = rak_binding.rak_pub();
            self.verify_node_identity(rak).await?;
        }

        Ok(Some(Arc::new(SessionInfo {
            rak_binding,
            verified_attestation: vect.verified_attestation,
            endorsed_by: vect.node_id,
        })))
    }

    /// Session information.
    pub fn session_info(&self) -> Option<Arc<SessionInfo>> {
        self.info.clone()
    }

    /// Negotiated protocol, available once the session is connected.
    pub fn protocol(&self) -> Option<Protocol> {
        match self.state {
            State::Transport(_, protocol) => Some(protocol),
            _ => None,
        }
    }

    /// Whether the session handshake has completed and the session
    /// is in transport mode.
    pub fn is_connected(&self) -> bool {
        matches!(self.state, State::Transport(..))
    }

    /// Whether the session is connected to one of the given nodes.
    pub fn is_connected_to(&self, nodes: &[signature::PublicKey]) -> bool {
        nodes.iter().any(|&node| Some(node) == self.remote_node)
    }

    /// Whether the session is in closed state.
    pub fn is_closed(&self) -> bool {
        matches!(self.state, State::Closed)
    }

    /// Whether the session is in unauthenticated transport state. In this state the session can
    /// only be used to transmit a close notification.
    pub fn is_unauthenticated(&self) -> bool {
        matches!(self.state, State::UnauthenticatedTransport(_))
    }

    /// Return remote node identifier.
    pub fn get_remote_node(&self) -> Result<signature::PublicKey> {
        self.remote_node.ok_or(SessionError::NodeNotSet.into())
    }

    /// Set the remote node identifier.
    pub fn set_remote_node(&mut self, node: signature::PublicKey) -> Result<()> {
        if self.remote_node.is_some() {
            return Err(SessionError::NodeAlreadySet.into());
        }
        self.remote_node = Some(node);
        Ok(())
    }

    /// Verify the identity of the remote node by comparing the given RAK with the trusted RAK
    /// obtained from the consensus layer registry service.
    async fn verify_node_identity(&self, rak: signature::PublicKey) -> Result<()> {
        let consensus_verifier = self
            .cfg
            .consensus_verifier
            .as_ref()
            .expect("consensus verifier should be set");
        let runtime_id = self
            .cfg
            .remote_runtime_id
            .ok_or(SessionError::RuntimeNotSet)?;
        let node = self.remote_node.ok_or(SessionError::NodeNotSet)?;

        let consensus_state = consensus_verifier.latest_state().await?;
        // TODO: Make this access async.
        let node = tokio::task::block_in_place(move || -> Result<_> {
            let registry_state = RegistryState::new(&consensus_state);
            Ok(registry_state
                .node(&node)?
                .ok_or(SessionError::NodeNotRegistered)?)
        })?;

        let verified = node
            .runtimes
            .unwrap_or_default()
            .iter()
            .filter(|rt| rt.id == runtime_id)
            .flat_map(|rt| &rt.capabilities.tee)
            .any(|tee| tee.rak == rak);

        if !verified {
            return Err(SessionError::RAKNotFound.into());
        }
        Ok(())
    }
}

/// Binding of the session's static public key to a remote attestation
/// verification report through the use of the remote attestation key.
///
/// The signature chain is as follows:
///
/// * `avr` contains the remote attestation verification report which
///   binds RAK to the remote attestation.
/// * `rak_pub` contains the public part of RAK.
/// * `binding` is signed by `rak_pub` and binds the session's static
///   public key to RAK.
#[derive(Clone, Debug, cbor::Encode, cbor::Decode)]
#[cbor(tag = "v")]
pub enum RAKBinding {
    /// Old V0 format that only supported IAS quotes.
    #[cbor(rename = 0, missing)]
    V0 {
        rak_pub: PublicKey,
        binding: Signature,
        avr: ias::AVR,
    },

    /// New V1 format that supports both IAS and PCS quotes.
    #[cbor(rename = 1)]
    V1 {
        rak_pub: PublicKey,
        binding: Signature,
        quote: Quote,
    },

    /// V2 format which supports endorsed CapabilityTEE structures.
    #[cbor(rename = 2)]
    V2 {
        ect: EndorsedCapabilityTEE,
        binding: Signature,
    },
}

impl RAKBinding {
    /// Public part of the RAK.
    pub fn rak_pub(&self) -> PublicKey {
        match self {
            Self::V0 { rak_pub, .. } => *rak_pub,
            Self::V1 { rak_pub, .. } => *rak_pub,
            Self::V2 { ect, .. } => ect.capability_tee.rak,
        }
    }

    /// Signature from RAK, binding the session's static public key to RAK.
    fn binding(&self) -> Signature {
        match self {
            Self::V0 { binding, .. } => *binding,
            Self::V1 { binding, .. } => *binding,
            Self::V2 { binding, .. } => *binding,
        }
    }

    /// Verify the RAK binding.
    pub fn verify(
        &self,
        remote_static: &[u8],
        remote_enclaves: &Option<HashSet<EnclaveIdentity>>,
        policy: &QuotePolicy,
    ) -> Result<VerifiedEndorsedCapabilityTEE> {
        let vect = self.verify_inner(policy)?;

        // Ensure that the report data includes the hash of the node's RAK.
        // NOTE: For V2 this check is part of verify_inner so it is not really needed.
        Identity::verify_binding(&vect.verified_attestation.quote, &self.rak_pub())?;

        // Verify MRENCLAVE/MRSIGNER.
        if let Some(ref remote_enclaves) = remote_enclaves {
            if !remote_enclaves.contains(&vect.verified_attestation.quote.identity) {
                return Err(SessionError::MismatchedEnclaveIdentity.into());
            }
        }

        // Verify remote static key binding.
        self.binding()
            .verify(&self.rak_pub(), &RAK_SESSION_BINDING_CONTEXT, remote_static)?;

        Ok(vect)
    }

    fn verify_inner(&self, policy: &QuotePolicy) -> Result<VerifiedEndorsedCapabilityTEE> {
        match self {
            Self::V0 { ref avr, .. } => {
                ias::verify(avr, &policy.ias.clone().unwrap_or_default()).map(|vq| vq.into())
            }
            Self::V1 { ref quote, .. } => quote.verify(policy).map(|vq| vq.into()),
            Self::V2 { ref ect, .. } => ect.verify(policy),
        }
    }
}

/// Session configuration.
#[derive(Clone, Default)]
struct Config {
    protocol_policy: ProtocolPolicy,
    consensus_verifier: Option<Arc<dyn Verifier>>,
    identity: Option<Arc<Identity>>,
    remote_enclaves: Option<HashSet<EnclaveIdentity>>,
    remote_runtime_id: Option<Namespace>,
    use_endorsement: bool,
    policy: Option<Arc<QuotePolicy>>,
}

/// Session builder.
#[derive(Clone, Default)]
pub struct Builder {
    cfg: Config,
}

impl Builder {
    /// Return the configured Noise protocol policy.
    pub fn get_protocol_policy(&self) -> ProtocolPolicy {
        self.cfg.protocol_policy
    }

    /// Configure Noise negotiation for both initiator and responder sessions.
    pub fn protocol_policy(mut self, policy: ProtocolPolicy) -> Self {
        self.cfg.protocol_policy = policy;
        self
    }

    /// Return remote enclave identities if configured in the builder.
    pub fn get_remote_enclaves(&self) -> &Option<HashSet<EnclaveIdentity>> {
        &self.cfg.remote_enclaves
    }

    /// Enable remote enclave identity verification.
    pub fn remote_enclaves(mut self, enclaves: Option<HashSet<EnclaveIdentity>>) -> Self {
        self.cfg.remote_enclaves = enclaves;
        self
    }

    /// Return remote runtime ID if configured in the builder.
    pub fn get_remote_runtime_id(&self) -> &Option<Namespace> {
        &self.cfg.remote_runtime_id
    }

    /// Set remote runtime ID for node identity verification.
    pub fn remote_runtime_id(mut self, id: Option<Namespace>) -> Self {
        self.cfg.remote_runtime_id = id;
        self
    }

    /// Enable remote node identity verification.
    pub fn consensus_verifier(mut self, verifier: Option<Arc<dyn Verifier>>) -> Self {
        self.cfg.consensus_verifier = verifier;
        self
    }

    /// Return quote policy if configured in the builder.
    pub fn get_quote_policy(&self) -> &Option<Arc<QuotePolicy>> {
        &self.cfg.policy
    }

    /// Configure quote policy used for remote quote verification.
    pub fn quote_policy(mut self, policy: Option<Arc<QuotePolicy>>) -> Self {
        self.cfg.policy = policy;
        self
    }

    /// Use endorsement from host node when establishing sessions.
    pub fn use_endorsement(mut self, use_endorsement: bool) -> Self {
        self.cfg.use_endorsement = use_endorsement;
        self
    }

    /// Return the local identity if configured in the builder.
    pub fn get_local_identity(&self) -> &Option<Arc<Identity>> {
        &self.cfg.identity
    }

    /// Enable RAK binding.
    pub fn local_identity(mut self, identity: Arc<Identity>) -> Self {
        self.cfg.identity = Some(identity);
        self
    }

    /// Build initiator session.
    pub fn build_initiator(self) -> Result<Session> {
        Session::new(self.cfg, true)
    }

    /// Build responder session.
    pub fn build_responder(self) -> Result<Session> {
        Session::new(self.cfg, false)
    }
}
