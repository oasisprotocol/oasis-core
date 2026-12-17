use std::sync::Arc;

use super::{
    hfs, Builder,
    Protocol::{Xx25519ChaChaPolySha256, XxHfs25519MlKem1024ChaChaPolySha256},
    ProtocolPolicy, RAKBinding, Session, RAK_SESSION_BINDING_CONTEXT,
};
use crate::{
    enclave_rpc::types::{Message, Request},
    identity::Identity,
};

async fn step(session: &mut Session, input: &[u8]) -> Vec<u8> {
    let mut output = vec![];
    let message = session.process_data(input, &mut output).await.unwrap();
    assert!(message.is_none());
    output
}

async fn expect_rejection(session: &mut Session, input: &[u8]) {
    let mut output = vec![];
    assert!(session.process_data(input, &mut output).await.is_err());
    assert!(output.is_empty());
    assert!(session.is_closed());
}

#[tokio::test]
async fn test_base_protocol_is_implicit() {
    assert_eq!(Xx25519ChaChaPolySha256 as u8, 0x00);
    let mut initiator = Builder::default()
        .protocol_policy(ProtocolPolicy::Require(Xx25519ChaChaPolySha256))
        .build_initiator()
        .unwrap();
    // An XX-only initiator sends just the ephemeral key, with no ID byte.
    assert_eq!(step(&mut initiator, &[]).await.len(), 32);
}

#[tokio::test]
async fn test_negotiated_rak_binding() {
    // Drive snow directly on the responder side. A large quote can make a legacy response
    // long enough to be parsed as XXhfs, in which case trial decryption must still work.
    let identity = Arc::new(Identity::new_with_test_quote());
    let xx = || snow::Builder::new("Noise_XX_25519_ChaChaPoly_SHA256".parse().unwrap());
    let xxhfs = hfs::builder().unwrap().prologue(&[0x01]).unwrap();
    for (protocol, builder, binding) in [
        (Xx25519ChaChaPolySha256, xx(), vec![]),
        (Xx25519ChaChaPolySha256, xx(), vec![0; 2048]),
        (XxHfs25519MlKem1024ChaChaPolySha256, xxhfs, vec![]),
    ] {
        let mut initiator = Builder::default()
            .local_identity(identity.clone())
            .build_initiator()
            .unwrap();
        let first = step(&mut initiator, &[]).await;
        // Independent X25519 ephemeral keys, protocol ID and ML-KEM-1024 encapsulation key.
        assert_eq!(first.len(), 32 + 1 + 32 + 1568);
        assert_eq!(first[32], 0x01);
        assert_ne!(&first[..32], &first[33..65]);
        let message = if protocol == Xx25519ChaChaPolySha256 {
            &first[..]
        } else {
            &first[33..]
        };
        let keypair = builder.generate_keypair().unwrap();
        let mut responder = builder
            .local_private_key(&keypair.private)
            .unwrap()
            .build_responder()
            .unwrap();
        let mut buf = vec![0; 65535];
        responder.read_message(message, &mut buf).unwrap();
        let len = responder.write_message(&binding, &mut buf).unwrap();
        let third = step(&mut initiator, &buf[..len]).await;
        let len = responder.read_message(&third, &mut buf).unwrap();
        let rak: RAKBinding = cbor::from_slice(&buf[..len]).unwrap();
        rak.binding()
            .verify(
                &identity.public_rak(),
                &RAK_SESSION_BINDING_CONTEXT,
                responder.get_remote_static().unwrap(),
            )
            .unwrap();
        if binding.is_empty() {
            assert_eq!(initiator.protocol(), Some(protocol));
        } else {
            // The dummy binding must fail verification, not trigger a new negotiation.
            assert!(initiator.is_unauthenticated());
        }
        let mut close = vec![];
        initiator.write_message(Message::Close, &mut close).unwrap();
        let mut transport = responder.into_transport_mode().unwrap();
        let len = transport.read_message(&close, &mut buf).unwrap();
        assert!(matches!(
            cbor::from_slice(&buf[..len]).unwrap(),
            Message::Close
        ));
    }
}

#[tokio::test]
async fn test_stripped_offer() {
    let mut initiator = Builder::default().build_initiator().unwrap();
    let mut responder = Builder::default().build_responder().unwrap();
    let first = step(&mut initiator, &[]).await;
    // Only the legacy public key reaches the responder. Its XX reply must not authenticate
    // against the original offer, even though the initiator permits legacy sessions.
    let second = step(&mut responder, &first[..32]).await;
    expect_rejection(&mut initiator, &second).await;
}

#[tokio::test]
async fn test_malformed_offer() {
    let mut initiator = Builder::default().build_initiator().unwrap();
    let first = step(&mut initiator, &[]).await;
    let mut nested_xx = first.clone();
    nested_xx[32] = 0x00;
    let mut unknown = first.clone();
    unknown[32] = 0xff;
    let mut trailing = first.clone();
    trailing.push(0);
    let mut invalid_key = first.clone();
    invalid_key[32 + 1 + 32..].fill(0xff);

    for malformed in [
        &first[..33],
        &first[..first.len() - 1],
        &nested_xx,
        &unknown,
        &trailing,
        &invalid_key,
    ] {
        let mut responder = Builder::default().build_responder().unwrap();
        expect_rejection(&mut responder, malformed).await;
    }
}

#[tokio::test]
async fn test_tampered_xxhfs_response() {
    let mut initiator = Builder::default().build_initiator().unwrap();
    let mut responder = Builder::default().build_responder().unwrap();
    let first = step(&mut initiator, &[]).await;
    let mut second = step(&mut responder, &first).await;
    second[32] ^= 1;
    expect_rejection(&mut initiator, &second).await;
}

#[tokio::test]
async fn test_xxhfs_authentication_failure() {
    let mut initiator = Builder::default()
        .remote_enclaves(Some(Default::default()))
        .build_initiator()
        .unwrap();
    let mut responder = Builder::default().build_responder().unwrap();
    let first = step(&mut initiator, &[]).await;
    let second = step(&mut responder, &first).await;
    let third = step(&mut initiator, &second).await;
    assert!(step(&mut responder, &third).await.is_empty());
    assert_eq!(
        responder.protocol(),
        Some(XxHfs25519MlKem1024ChaChaPolySha256)
    );
    assert!(initiator.is_unauthenticated());
    assert!(!initiator.is_connected());

    let request = Message::Request(Request {
        method: "test".to_string(),
        args: cbor::to_value(42),
    });
    let mut output = vec![];
    assert!(initiator.write_message(request, &mut output).is_err());
    initiator
        .write_message(Message::Close, &mut output)
        .unwrap();
    assert!(matches!(
        responder.process_data(&output, vec![]).await.unwrap(),
        Some(Message::Close)
    ));
}
