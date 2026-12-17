package byzantine

import (
	"bytes"
	"crypto/rand"
	"fmt"

	"github.com/spf13/viper"

	"github.com/oasisprotocol/oasis-core/go/common/cbor"
	"github.com/oasisprotocol/oasis-core/go/common/crypto/signature"
	fileSigner "github.com/oasisprotocol/oasis-core/go/common/crypto/signature/signers/file"
	memorySigner "github.com/oasisprotocol/oasis-core/go/common/crypto/signature/signers/memory"
	"github.com/oasisprotocol/oasis-core/go/common/identity"
	"github.com/oasisprotocol/oasis-core/go/common/node"
	"github.com/oasisprotocol/oasis-core/go/common/sgx"
	"github.com/oasisprotocol/oasis-core/go/common/sgx/pcs"
	sgxQuote "github.com/oasisprotocol/oasis-core/go/common/sgx/quote"
)

func initDefaultIdentity(dataDir string) (*identity.Identity, error) {
	signerRoles := append([]signature.SignerRole{signature.SignerEntity}, identity.RequiredSignerRoles...)
	signerFactory, err := fileSigner.NewFactory(dataDir, signerRoles...)
	if err != nil {
		return nil, fmt.Errorf("identity NewFactory: %w", err)
	}
	id, err := identity.LoadOrGenerate(dataDir, signerFactory)
	if err != nil {
		return nil, fmt.Errorf("identity LoadOrGenerate: %w", err)
	}
	return id, nil
}

// Initializes fake CapabilitiesSGX and RAK.
// To also populate EnclaveIdentity in the Quote from
// runtime.version.fake_enclave flag, this function requires viper to be
// initialized and the flag registered first.
func initFakeCapabilitiesSGX(nodeID signature.PublicKey) (signature.Signer, *node.Capabilities, error) {
	// Get fake RAK.
	fr, err := memorySigner.NewFactory().Generate(signature.SignerUnknown, rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	rakHash := node.HashRAK(fr.Public())

	// Read EnclaveIdentity from cmd.
	// Requires viper to be initialized before that!
	v := viper.GetString(CfgVersionFakeEnclaveID)
	enclaveIdentity := sgx.EnclaveIdentity{}
	if v != "" {
		if err = enclaveIdentity.UnmarshalHex(v); err != nil {
			return nil, nil, err
		}
	}

	// Prepare SGX report with enclave identity and rak hash contained in the report data.
	var (
		cpuSvn     = [16]byte{}
		miscSelect = uint32(0)
		attributes = sgx.Attributes{Flags: sgx.AttributeDebug}
		mrEnclave  = enclaveIdentity.MrEnclave
		mrSigner   = enclaveIdentity.MrSigner
		isvProdID  = uint16(0)
		isvSvn     = uint16(0)
		reportData = [64]byte{}
	)
	copy(reportData[:], rakHash[:])

	sgxReport := pcs.NewSgxReport(cpuSvn, miscSelect, attributes, mrEnclave, mrSigner, isvProdID, isvSvn, reportData)
	rawReport, err := sgxReport.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}

	// Generate a quote.
	rawQuote, err := pcs.NewMockQuote(rawReport)
	if err != nil {
		return nil, nil, err
	}

	var quote pcs.Quote
	err = quote.UnmarshalBinary(rawQuote)
	if err != nil {
		return nil, nil, err
	}

	// Verify fields.
	if quote.Header().TeeType() != pcs.TeeTypeSGX {
		return nil, nil, fmt.Errorf("invalid quote TEE type")
	}
	if !bytes.Equal(quote.Header().QEVendorID()[:], pcs.QEVendorID_Intel[:]) {
		return nil, nil, fmt.Errorf("invalid quote QE vendor ID")
	}
	if quote.Header().AttestationKeyType() != pcs.AttestationKeyECDSA_P256 {
		return nil, nil, fmt.Errorf("invalid quote attestation key type")
	}
	if quote.ReportBody().AsEnclaveIdentity() != enclaveIdentity {
		return nil, nil, fmt.Errorf("invalid quote enclave identity")
	}
	if !bytes.Equal(quote.ReportBody().ReportData()[:], reportData[:]) {
		return nil, nil, fmt.Errorf("invalid quote report data")
	}

	// Generate attestation signature.
	h := node.HashAttestation(quote.ReportBody().ReportData()[:], nodeID, 1, nil)
	attestationSig, err := signature.Sign(fr, node.AttestationSignatureContext, h)
	if err != nil {
		return nil, nil, err
	}

	// Populate TEE attribute.
	fc := node.Capabilities{
		TEE: &node.CapabilityTEE{
			Hardware: node.TEEHardwareIntelSGX,
			Attestation: cbor.Marshal(node.SGXAttestation{
				Versioned: cbor.NewVersioned(node.LatestSGXAttestationVersion),
				Quote: sgxQuote.Quote{
					PCS: &pcs.QuoteBundle{
						Quote: rawQuote,
					},
				},
				Height:    1,
				Signature: attestationSig.Signature,
			}),
			RAK: fr.Public(),
		},
	}

	return fr, &fc, nil
}
