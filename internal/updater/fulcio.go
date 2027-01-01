package updater

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

const (
	// githubActionsOIDCIssuer is the exact OIDC token issuer required on release certificates.
	githubActionsOIDCIssuer = "https://token.actions.githubusercontent.com"

	// sigstoreFulcioRootPEM is the production Sigstore Public Good Fulcio Root CA
	// (O=sigstore.dev, CN=sigstore) from https://fulcio.sigstore.dev/api/v2/trustBundle.
	sigstoreFulcioRootPEM = `-----BEGIN CERTIFICATE-----
MIIB9zCCAXygAwIBAgIUALZNAPFdxHPwjeDloDwyYChAO/4wCgYIKoZIzj0EAwMw
KjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9yZTAeFw0y
MTEwMDcxMzU2NTlaFw0zMTEwMDUxMzU2NThaMCoxFTATBgNVBAoTDHNpZ3N0b3Jl
LmRldjERMA8GA1UEAxMIc2lnc3RvcmUwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAT7
XeFT4rb3PQGwS4IajtLk3/OlnpgangaBclYpsYBr5i+4ynB07ceb3LP0OIOZdxex
X69c5iVuyJRQ+Hz05yi+UF3uBWAlHpiS5sh0+H2GHE7SXrk1EC5m1Tr19L9gg92j
YzBhMA4GA1UdDwEB/wQEAwIBBjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBRY
wB5fkUWlZql6zJChkyLQKsXF+jAfBgNVHSMEGDAWgBRYwB5fkUWlZql6zJChkyLQ
KsXF+jAKBggqhkjOPQQDAwNpADBmAjEAj1nHeXZp+13NWBNa+EDsDP8G1WWg1tCM
WP/WHPqpaVo0jhsweNFZgSs0eE7wYI4qAjEA2WB9ot98sIkoF3vZYdd3/VtWB5b9
TNMea7Ix/stJ5TfcLLeABLE4BNJOsQ4vnBHJ
-----END CERTIFICATE-----`

	// sigstoreFulcioIntermediatePEM is the production Sigstore Public Good Fulcio Intermediate CA
	// (O=sigstore.dev, CN=sigstore-intermediate) from https://fulcio.sigstore.dev/api/v2/trustBundle.
	sigstoreFulcioIntermediatePEM = `-----BEGIN CERTIFICATE-----
MIICGjCCAaGgAwIBAgIUALnViVfnU0brJasmRkHrn/UnfaQwCgYIKoZIzj0EAwMw
KjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9yZTAeFw0y
MjA0MTMyMDA2MTVaFw0zMTEwMDUxMzU2NThaMDcxFTATBgNVBAoTDHNpZ3N0b3Jl
LmRldjEeMBwGA1UEAxMVc2lnc3RvcmUtaW50ZXJtZWRpYXRlMHYwEAYHKoZIzj0C
AQYFK4EEACIDYgAE8RVS/ysH+NOvuDZyPIZtilgUF9NlarYpAd9HP1vBBH1U5CV7
7LSS7s0ZiH4nE7Hv7ptS6LvvR/STk798LVgMzLlJ4HeIfF3tHSaexLcYpSASr1kS
0N/RgBJz/9jWCiXno3sweTAOBgNVHQ8BAf8EBAMCAQYwEwYDVR0lBAwwCgYIKwYB
BQUHAwMwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQU39Ppz1YkEZb5qNjp
KFWixi4YZD8wHwYDVR0jBBgwFoAUWMAeX5FFpWapesyQoZMi0CrFxfowCgYIKoZI
zj0EAwMDZwAwZAIwPCsQK4DYiZYDPIaDi5HFKnfxXx6ASSVmERfsynYBiX2X6SJR
nZU84/9DZdnFvvxmAjBOt6QpBlc4J/0DxvkTCqpclvziL6BCCPnjdlIB3Pu3BxsP
mygUY7Ii2zbdCdliiow=
-----END CERTIFICATE-----`
)

var (
	oidFulcioIssuerV1 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	oidFulcioIssuerV2 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
)

func defaultFulcioPools() (*x509.CertPool, *x509.CertPool, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(sigstoreFulcioRootPEM)) {
		return nil, nil, errors.New("load embedded Fulcio root CA")
	}
	intermediates := x509.NewCertPool()
	if !intermediates.AppendCertsFromPEM([]byte(sigstoreFulcioIntermediatePEM)) {
		return nil, nil, errors.New("load embedded Fulcio intermediate CA")
	}
	return roots, intermediates, nil
}

// verifyChecksumsSignature authenticates checksums.txt against its keyless Sigstore
// Fulcio X.509 certificate chain, exact GitHub Actions tag workflow SAN URI,
// OIDC issuer extension, and ECDSA P-256/P-384 ASN.1 signature using pure Go stdlib.
func verifyChecksumsSignature(
	checksumsRaw []byte,
	sigRaw []byte,
	certRaw []byte,
	repo string,
	canonicalTag string,
	customRoots *x509.CertPool,
) error {
	if !isValidRepoSlug(repo) {
		return fmt.Errorf("invalid repository slug %q", repo)
	}
	maj, min, pat, ok := parseTriplet(canonicalTag)
	if !ok || canonicalTag != fmt.Sprintf("v%d.%d.%d", maj, min, pat) {
		return fmt.Errorf("non-canonical release tag %q", canonicalTag)
	}

	certs, err := decodeCertificateBundle(certRaw)
	if err != nil {
		return fmt.Errorf("parse checksums.txt.pem: %w", err)
	}
	leaf := certs[0]
	if leaf.IsCA {
		return errors.New("signing certificate must not be a CA certificate")
	}
	if leaf.NotAfter.Before(leaf.NotBefore) {
		return errors.New("signing certificate has inverted validity window")
	}

	var roots *x509.CertPool
	var intermediates *x509.CertPool
	if customRoots != nil {
		roots = customRoots
		intermediates = x509.NewCertPool()
	} else {
		var poolErr error
		roots, intermediates, poolErr = defaultFulcioPools()
		if poolErr != nil {
			return poolErr
		}
	}
	for _, extra := range certs[1:] {
		intermediates.AddCert(extra)
	}

	verifyOpts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   leaf.NotBefore,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	if _, err := leaf.Verify(verifyOpts); err != nil {
		return fmt.Errorf("verify Fulcio certificate chain: %w", err)
	}

	expectedSAN := fmt.Sprintf("https://github.com/%s/.github/workflows/release.yml@refs/tags/%s", repo, canonicalTag)
	if len(leaf.URIs) != 1 || leaf.URIs[0] == nil || leaf.URIs[0].String() != expectedSAN {
		var got []string
		for _, u := range leaf.URIs {
			if u != nil {
				got = append(got, u.String())
			}
		}
		return fmt.Errorf("certificate SAN URI mismatch: got %v, want [%s]", got, expectedSAN)
	}

	if err := verifyFulcioOIDCIssuer(leaf, githubActionsOIDCIssuer); err != nil {
		return err
	}

	sigText := strings.TrimSpace(string(sigRaw))
	if sigText == "" {
		return errors.New("empty checksums.txt.sig signature")
	}
	sigDER, err := base64.StdEncoding.DecodeString(sigText)
	if err != nil {
		return fmt.Errorf("decode base64 checksums.txt.sig: %w", err)
	}

	ecdsaPub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("unsupported signing public key type %T (want *ecdsa.PublicKey)", leaf.PublicKey)
	}
	digest := sha256.Sum256(checksumsRaw)
	if !ecdsa.VerifyASN1(ecdsaPub, digest[:], sigDER) {
		return errors.New("ECDSA signature verification failed for checksums.txt")
	}
	return nil
}

func decodeCertificateBundle(certRaw []byte) ([]*x509.Certificate, error) {
	trimmed := bytes.TrimSpace(certRaw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty certificate payload")
	}
	pemBytes := trimmed
	if !bytes.Contains(trimmed, []byte("-----BEGIN")) {
		decoded, err := base64.StdEncoding.DecodeString(string(trimmed))
		if err != nil {
			return nil, fmt.Errorf("decode base64 certificate bundle: %w", err)
		}
		pemBytes = bytes.TrimSpace(decoded)
	}

	const maxBundleCerts = 8
	certs := make([]*x509.Certificate, 0, 2)
	rest := pemBytes
	for len(bytes.TrimSpace(rest)) > 0 {
		if len(certs) >= maxBundleCerts {
			return nil, errors.New("certificate bundle exceeds maximum chain length")
		}
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, errors.New("invalid PEM block in certificate bundle")
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block type %q", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse X.509 certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("no X.509 certificates found in bundle")
	}
	return certs, nil
}

func verifyFulcioOIDCIssuer(leaf *x509.Certificate, expectedIssuer string) error {
	foundV1 := false
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(oidFulcioIssuerV1) {
			foundV1 = true
			val, err := decodeRawOrASN1String(ext.Value)
			if err != nil || val != expectedIssuer {
				return fmt.Errorf("Fulcio OIDC issuer v1 mismatch: got %q, want %q", val, expectedIssuer)
			}
		} else if ext.Id.Equal(oidFulcioIssuerV2) {
			var v2 string
			rest, err := asn1.Unmarshal(ext.Value, &v2)
			if err != nil || len(rest) != 0 || v2 != expectedIssuer {
				return fmt.Errorf("Fulcio OIDC issuer v2 mismatch: got %q, want %q", v2, expectedIssuer)
			}
		}
	}
	if !foundV1 {
		return errors.New("missing Fulcio OIDC issuer extension (1.3.6.1.4.1.57264.1.1)")
	}
	return nil
}

func decodeRawOrASN1String(raw []byte) (string, error) {
	if len(raw) == 0 {
		return "", errors.New("empty extension value")
	}
	var decoded string
	if rest, err := asn1.Unmarshal(raw, &decoded); err == nil && len(rest) == 0 {
		return decoded, nil
	}
	return string(raw), nil
}

func isValidRepoSlug(repo string) bool {
	parts := strings.Split(repo, "/")
	if len(parts) != 2 {
		return false
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return false
		}
		for i := 0; i < len(p); i++ {
			c := p[i]
			isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			if !isAlphaNum && c != '-' && c != '_' && c != '.' {
				return false
			}
		}
	}
	return true
}
