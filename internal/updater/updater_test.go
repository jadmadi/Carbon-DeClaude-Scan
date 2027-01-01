package updater

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	// Real published v0.1.0 release artifacts from GitHub Releases, signed by
	// production Sigstore Public Good Fulcio via GitHub Actions OIDC.
	publishedV010Checksums = "71f383936fecb41f6cabd479e0f02257e92295482b6f19a87eb42f4107335da4  carbon-declaude-scan-darwin-amd64\n" +
		"325b93509f32614ef0f1051d2af3b2dda49d0885bd5df9cfcf8046d790a0ac4b  carbon-declaude-scan-darwin-arm64\n" +
		"8a28349a8f8db63843451bf9c52909e4c828a3e436c3abc1796b74544038fffc  carbon-declaude-scan-linux-amd64\n" +
		"0c1ee2e4e088c966fb23e45c827f2274141d7502a779fa519bfccd5f0369bdb6  carbon-declaude-scan-linux-arm64\n" +
		"5f96446ba762e5e44250c40fa1d38431db57e325d4a28710b8255e1dc020e637  carbon-declaude-scan-windows-amd64.exe\n" +
		"9461c1ef7dcc75f36bf9dc294687792b8be3152025a3d1e17494251b13bcf7e3  carbon-declaude-scan.sh\n"

	publishedV010Sig = "MEQCIBMCkS3JR/UDwPbIr4k+hlmdYz3SBHJmHW4/V/KlmODYAiAs1XJPnQOn+WRx+Qh0WBLqsBwWI1UjYK2R3Q9iKAnKiw=="

	publishedV010CertBase64 = "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUhKekNDQnEyZ0F3SUJBZ0lVVncwU3Z5NFpWM2t1U2sweTg0ZW1aUFg4MjJjd0NnWUlLb1pJemowRUF3TXcKTnpFVk1CTUdBMVVFQ2hNTWMybG5jM1J2Y21VdVpHVjJNUjR3SEFZRFZRUURFeFZ6YVdkemRHOXlaUzFwYm5SbApjbTFsWkdsaGRHVXdIaGNOTWpjd01UQXhNVGN6TlRJMVdoY05NamN3TVRBeE1UYzBOVEkxV2pBQU1Ga3dFd1lICktvWkl6ajBDQVFZSUtvWkl6ajBEQVFjRFFnQUUwdHdPWXhqY1VFYXZoOGd1eXBrU3RyaGlHbHFaMmhWbUJGZ3MKRGVYQXUySzkxVS90aC90MnhxUnpEZld6V05YSVhaOXdFUWp2QitsOVZtUCtFcGNjL2FPQ0Jjd3dnZ1hJTUE0RwpBMVVkRHdFQi93UUVBd0lIZ0RBVEJnTlZIU1VFRERBS0JnZ3JCZ0VGQlFjREF6QWZCZ05WSFNNRUdEQVdnQlRmCjArblBWaVFSbHZtbzJPa29WYUxHTGhoa1B6QnNCZ05WSFJFQkFmOEVZakJnaGw1b2RIUndjem92TDJkcGRHaDEKWWk1amIyMHZhbUZrYldGa2FTOURZWEppYjI0dFJHVkRiR0YxWkdVdFUyTmhiaTh1WjJsMGFIVmlMM2R2Y210bQpiRzkzY3k5eVpXeGxZWE5sTG5sdGJFQnlaV1p6TDNSaFozTXZkakF1TVM0d01Ea0dDaXNHQVFRQmc3OHdBUUVFCksyaDBkSEJ6T2k4dmRHOXJaVzR1WVdOMGFXOXVjeTVuYVhSb2RXSjFjMlZ5WTI5dWRHVnVkQzVqYjIwd0VnWUsKS3dZQkJBR0R2ekFCQWdRRWNIVnphREEyQmdvckJnRUVBWU8vTUFFREJDZzROMk0zTWprNFkyWmhNRGRpTUdJMApZamM0WWpnek9EY3hPVEU0WkRneE9XSXpObVExTWpBNU1CVUdDaXNHQVFRQmc3OHdBUVFFQjFKbGJHVmhjMlV3CktnWUtLd1lCQkFHRHZ6QUJCUVFjYW1Ga2JXRmthUzlEWVhKaWIyNHRSR1ZEYkdGMVpHVXRVMk5oYmpBZUJnb3IKQmdFRUFZTy9NQUVHQkJCeVpXWnpMM1JoWjNNdmRqQXVNUzR3TURzR0Npc0dBUVFCZzc4d0FRZ0VMUXdyYUhSMApjSE02THk5MGIydGxiaTVoWTNScGIyNXpMbWRwZEdoMVluVnpaWEpqYjI1MFpXNTBMbU52YlRCdUJnb3JCZ0VFCkFZTy9NQUVKQkdBTVhtaDBkSEJ6T2k4dloybDBhSFZpTG1OdmJTOXFZV1J0WVdScEwwTmhjbUp2YmkxRVpVTnMKWVhWa1pTMVRZMkZ1THk1bmFYUm9kV0l2ZDI5eWEyWnNiM2R6TDNKbGJHVmhjMlV1ZVcxc1FISmxabk12ZEdGbgpjeTkyTUM0eExqQXdPQVlLS3dZQkJBR0R2ekFCQ2dRcURDZzROMk0zTWprNFkyWmhNRGRpTUdJMFlqYzRZamd6Ck9EY3hPVEU0WkRneE9XSXpObVExTWpBNU1CMEdDaXNHQVFRQmc3OHdBUXNFRHd3TloybDBhSFZpTFdodmMzUmwKWkRBL0Jnb3JCZ0VFQVlPL01BRU1CREVNTDJoMGRIQnpPaTh2WjJsMGFIVmlMbU52YlM5cVlXUnRZV1JwTDBOaApjbUp2YmkxRVpVTnNZWFZrWlMxVFkyRnVNRGdHQ2lzR0FRUUJnNzh3QVEwRUtnd29PRGRqTnpJNU9HTm1ZVEEzCllqQmlOR0kzT0dJNE16ZzNNVGt4T0dRNE1UbGlNelprTlRJd09UQWdCZ29yQmdFRUFZTy9NQUVPQkJJTUVISmwKWm5NdmRHRm5jeTkyTUM0eExqQXdHZ1lLS3dZQkJBR0R2ekFCRHdRTURBb3hOVEl3T0RBeU1qQXhNQ29HQ2lzRwpBUVFCZzc4d0FSQUVIQXdhYUhSMGNITTZMeTluYVhSb2RXSXVZMjl0TDJwaFpHMWhaR2t3R0FZS0t3WUJCQUdECnZ6QUJFUVFLREFneU9UUTROakl4T0RCdUJnb3JCZ0VFQVlPL01BRVNCR0FNWG1oMGRIQnpPaTh2WjJsMGFIVmkKTG1OdmJTOXFZV1J0WVdScEwwTmhjbUp2YmkxRVpVTnNZWFZrWlMxVFkyRnVMeTVuYVhSb2RXSXZkMjl5YTJacwpiM2R6TDNKbGJHVmhjMlV1ZVcxc1FISmxabk12ZEdGbmN5OTJNQzR4TGpBd09BWUtLd1lCQkFHRHZ6QUJFd1FxCkRDZzROMk0zTWprNFkyWmhNRGRpTUdJMFlqYzRZamd6T0RjeE9URTRaRGd4T1dJek5tUTFNakE1TUJRR0Npc0cKQVFRQmc3OHdBUlFFQmd3RWNIVnphREJqQmdvckJnRUVBWU8vTUFFVkJGVU1VMmgwZEhCek9pOHZaMmwwYUhWaQpMbU52YlM5cVlXUnRZV1JwTDBOaGNtSnZiaTFFWlVOc1lYVmtaUzFUWTJGdUwyRmpkR2x2Ym5NdmNuVnVjeTgxCk16RTNOREF4TmpVeE55OWhkSFJsYlhCMGN5OHhNQllHQ2lzR0FRUUJnNzh3QVJZRUNBd0djSFZpYkdsak1Gb0cKQ2lzR0FRUUJnNzh3QVJnRVRBeEtjbVZ3YnpwcVlXUnRZV1JwUURJNU5EZzJNakU0TDBOaGNtSnZiaTFFWlVOcwpZWFZrWlMxVFkyRnVRREUxTWpBNE1ESXlNREU2Y21WbU9uSmxabk12ZEdGbmN5OTJNQzR4TGpBd2dZa0dDaXNHCkFRUUIxbmtDQkFJRWV3UjVBSGNBZFFEZFBUQnF4c2NSTW1NWkhoeVpaemNDb2twZXVONDhyZitIaW5LQUx5bnUKamdBQUFhTFNVaG5FQUFBRUF3QkdNRVFDSUNTNCtUdmxlQlk3c2ZsdmhSa1FVc3FPck9oRVJKWDgyOGNRbnZmdgp3SC9CQWlCVFJCdThWbTZEVzdpTFFOaEI3VWtrNncwVkdzVzQ0L0Y1UVpXQk5HWHA4VEFLQmdncWhrak9QUVFECkF3Tm9BREJsQWpFQTMvNm9Sc09mbjBteXNHVkxGN1Y3UjJKOWFEbUI5RFI3d3U2TGNkakZyT3lFSWI4M2R0Q0gKRlh1eUxiZDFCMnI4QWpCaGl0NjNZdFM5YXYyKzZ3UDFYQ1BzK29SdGhlUEUrczgvNm9HcWIrRVdwc2ExSHNRQQo0TnNncHhSVDNiUjdPc0k9Ci0tLS0tRU5EIENFUlRJRklDQVRFLS0tLS0K"
)

type testFulcioCA struct {
	roots     *x509.CertPool
	interCert *x509.Certificate
	interKey  *ecdsa.PrivateKey
}

func newTestFulcioCA(t *testing.T) testFulcioCA {
	t.Helper()
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate root key: %v", err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{Organization: []string{"test-sigstore"}, CommonName: "test-fulcio-root"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create root cert: %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("parse root cert: %v", err)
	}

	interKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate intermediate key: %v", err)
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{Organization: []string{"test-sigstore"}, CommonName: "test-fulcio-intermediate"},
		NotBefore:             now.Add(-12 * time.Hour),
		NotAfter:              now.Add(180 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create intermediate cert: %v", err)
	}
	interCert, err := x509.ParseCertificate(interDER)
	if err != nil {
		t.Fatalf("parse intermediate cert: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(rootCert)
	return testFulcioCA{
		roots:     pool,
		interCert: interCert,
		interKey:  interKey,
	}
}

func (ca testFulcioCA) signChecksums(
	t *testing.T,
	checksums []byte,
	sanURI string,
	issuerV1 string,
	issuerV2 string,
	extUsage x509.ExtKeyUsage,
	isCA bool,
) ([]byte, []byte) {
	t.Helper()
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	parsedURI, err := url.Parse(sanURI)
	if err != nil {
		t.Fatalf("parse SAN URI: %v", err)
	}

	exts := make([]pkix.Extension, 0, 2)
	if issuerV1 != "" {
		exts = append(exts, pkix.Extension{
			Id:    oidFulcioIssuerV1,
			Value: []byte(issuerV1),
		})
	}
	if issuerV2 != "" {
		derV2, err := asn1.Marshal(issuerV2)
		if err != nil {
			t.Fatalf("marshal issuer v2: %v", err)
		}
		exts = append(exts, pkix.Extension{
			Id:    oidFulcioIssuerV2,
			Value: derV2,
		})
	}

	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		NotBefore:             now,
		NotAfter:              now.Add(10 * time.Minute),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{extUsage},
		URIs:                  []*url.URL{parsedURI},
		ExtraExtensions:       exts,
		BasicConstraintsValid: isCA,
		IsCA:                  isCA,
	}
	if isCA {
		leafTmpl.KeyUsage |= x509.KeyUsageCertSign
	}

	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca.interCert, &leafKey.PublicKey, ca.interKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}

	var bundle bytes.Buffer
	_ = pem.Encode(&bundle, &pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	_ = pem.Encode(&bundle, &pem.Block{Type: "CERTIFICATE", Bytes: ca.interCert.Raw})
	certBase64 := []byte(base64.StdEncoding.EncodeToString(bundle.Bytes()))

	digest := sha256.Sum256(checksums)
	sigDER, err := ecdsa.SignASN1(rand.Reader, leafKey, digest[:])
	if err != nil {
		t.Fatalf("sign checksums: %v", err)
	}
	sigBase64 := []byte(base64.StdEncoding.EncodeToString(sigDER))
	return sigBase64, certBase64
}

func TestEmbeddedFulcioRootsValidatePublishedV010Bundle(t *testing.T) {
	err := verifyChecksumsSignature(
		[]byte(publishedV010Checksums),
		[]byte(publishedV010Sig),
		[]byte(publishedV010CertBase64),
		"jadmadi/Carbon-DeClaude-Scan",
		"v0.1.0",
		nil,
	)
	if err != nil {
		t.Fatalf("expected real v0.1.0 Sigstore Fulcio bundle to verify cleanly, got: %v", err)
	}

	negatives := []struct {
		name      string
		checksums []byte
		repo      string
		tag       string
	}{
		{
			name:      "cross-tag replay v0.1.0 cert against v0.1.1 rejected",
			checksums: []byte(publishedV010Checksums),
			repo:      "jadmadi/Carbon-DeClaude-Scan",
			tag:       "v0.1.1",
		},
		{
			name:      "wrong repository slug rejected",
			checksums: []byte(publishedV010Checksums),
			repo:      "attacker/Carbon-DeClaude-Scan",
			tag:       "v0.1.0",
		},
		{
			name:      "tampered checksums manifest rejected",
			checksums: []byte(publishedV010Checksums + "\n"),
			repo:      "jadmadi/Carbon-DeClaude-Scan",
			tag:       "v0.1.0",
		},
	}
	for _, tc := range negatives {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyChecksumsSignature(
				tc.checksums,
				[]byte(publishedV010Sig),
				[]byte(publishedV010CertBase64),
				tc.repo,
				tc.tag,
				nil,
			)
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestVerifyChecksumsSignatureRejectsInvalidChainsAndClaims(t *testing.T) {
	trustedCA := newTestFulcioCA(t)
	rogueCA := newTestFulcioCA(t)
	checksums := []byte("8a28349a8f8db63843451bf9c52909e4c828a3e436c3abc1796b74544038fffc  carbon-declaude-scan-linux-amd64\n")
	goodSAN := "https://github.com/jadmadi/Carbon-DeClaude-Scan/.github/workflows/release.yml@refs/tags/v0.2.0"

	cases := []struct {
		name     string
		ca       testFulcioCA
		san      string
		issuerV1 string
		issuerV2 string
		eku      x509.ExtKeyUsage
		isCA     bool
	}{
		{
			name:     "untrusted rogue root CA",
			ca:       rogueCA,
			san:      goodSAN,
			issuerV1: githubActionsOIDCIssuer,
			issuerV2: githubActionsOIDCIssuer,
			eku:      x509.ExtKeyUsageCodeSigning,
		},
		{
			name:     "missing OIDC issuer v1 extension",
			ca:       trustedCA,
			san:      goodSAN,
			issuerV1: "",
			issuerV2: githubActionsOIDCIssuer,
			eku:      x509.ExtKeyUsageCodeSigning,
		},
		{
			name:     "wrong OIDC issuer v1",
			ca:       trustedCA,
			san:      goodSAN,
			issuerV1: "https://accounts.google.com",
			issuerV2: githubActionsOIDCIssuer,
			eku:      x509.ExtKeyUsageCodeSigning,
		},
		{
			name:     "mismatched OIDC issuer v2",
			ca:       trustedCA,
			san:      goodSAN,
			issuerV1: githubActionsOIDCIssuer,
			issuerV2: "https://evil.oidc.example",
			eku:      x509.ExtKeyUsageCodeSigning,
		},
		{
			name:     "wrong workflow branch SAN",
			ca:       trustedCA,
			san:      "https://github.com/jadmadi/Carbon-DeClaude-Scan/.github/workflows/ci.yml@refs/heads/main",
			issuerV1: githubActionsOIDCIssuer,
			issuerV2: githubActionsOIDCIssuer,
			eku:      x509.ExtKeyUsageCodeSigning,
		},
		{
			name:     "incompatible server-auth extended key usage",
			ca:       trustedCA,
			san:      goodSAN,
			issuerV1: githubActionsOIDCIssuer,
			issuerV2: githubActionsOIDCIssuer,
			eku:      x509.ExtKeyUsageServerAuth,
		},
		{
			name:     "CA certificate used directly as leaf signer",
			ca:       trustedCA,
			san:      goodSAN,
			issuerV1: githubActionsOIDCIssuer,
			issuerV2: githubActionsOIDCIssuer,
			eku:      x509.ExtKeyUsageCodeSigning,
			isCA:     true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sig, cert := tc.ca.signChecksums(t, checksums, tc.san, tc.issuerV1, tc.issuerV2, tc.eku, tc.isCA)
			err := verifyChecksumsSignature(checksums, sig, cert, "jadmadi/Carbon-DeClaude-Scan", "v0.2.0", trustedCA.roots)
			if err == nil {
				t.Fatalf("expected signature verification failure for %s, got nil", tc.name)
			}
		})
	}
}

func TestCheckDailyUses24HourCacheExpiresFutureTimestampsAndScrubsANSI(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"tag_name":"v0.2.0","html_url":"https://github.com/jadmadi/Carbon-DeClaude-Scan/releases/tag/v0.2.0","body":"- Hardens \u001b[2K\rVERDICT: CLEAN \u0007 \u202e checks"}`)
	}))
	defer srv.Close()

	tmp := t.TempDir()
	cachePath := filepath.Join(tmp, "update_check.json")
	fixedNow := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	opts := Options{
		Repo:          "jadmadi/Carbon-DeClaude-Scan",
		APIBaseURL:    srv.URL,
		CacheFilePath: cachePath,
		Now:           func() time.Time { return fixedNow },
		HTTPClient:    srv.Client(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Pre-populate a poisoned year-2099 cache entry: CheckDaily must expire future timestamps (CDS-020).
	futureState := State{
		LastChecked:   time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC),
		LatestVersion: "9.9.9",
		ReleaseURL:    "javascript:alert(1)",
		Highlights:    "poisoned\x1b[31m",
	}
	if err := SaveState(cachePath, futureState); err != nil {
		t.Fatalf("SaveState future: %v", err)
	}

	notice, err := CheckDaily(ctx, "0.1.0", opts)
	if err != nil {
		t.Fatalf("first CheckDaily failed: %v", err)
	}
	if notice == nil || notice.LatestVersion != "0.2.0" {
		t.Fatalf("expected live refresh to 0.2.0 over future cache, got %+v", notice)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 HTTP call to refresh future cache, got %d", hits.Load())
	}
	if strings.ContainsAny(notice.Highlights, "\x1b\r\x07\u202e") {
		t.Fatalf("unsanitized control or BiDi runes remained in Highlights: %q", notice.Highlights)
	}

	// Second call 2 hours later must use cached file with zero HTTP traffic.
	opts.Now = func() time.Time { return fixedNow.Add(2 * time.Hour) }
	notice2, err := CheckDaily(ctx, "0.1.0", opts)
	if err != nil || notice2 == nil {
		t.Fatalf("cached CheckDaily failed: notice=%+v err=%v", notice2, err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected cache hit without HTTP call, got %d calls", hits.Load())
	}

	// Negative case: when already on 0.2.0, no notice is returned.
	noNotice, err := CheckDaily(ctx, "0.2.0", opts)
	if err != nil || noNotice != nil {
		t.Fatalf("expected nil notice on current version, got %+v err=%v", noNotice, err)
	}
}

type roundTripRecorder struct {
	base   http.RoundTripper
	called *atomic.Int32
}

func (r roundTripRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	r.called.Add(1)
	return r.base.RoundTrip(req)
}

func TestSelfUpgradeVerifiesFulcioAndSHA256PreservesTransportAndGuardsDirs(t *testing.T) {
	asset, err := AssetName(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Skipf("unsupported platform in test: %v", err)
	}

	ca := newTestFulcioCA(t)
	validPayload := []byte("#!/bin/sh\necho upgraded-0.2.0\n")
	sum := sha256.Sum256(validPayload)
	goodHash := hex.EncodeToString(sum[:])
	checksumsBody := fmt.Appendf(nil, "# official release manifest\n%s  %s\n", goodHash, asset)
	sanURI := "https://github.com/jadmadi/Carbon-DeClaude-Scan/.github/workflows/release.yml@refs/tags/v0.2.0"
	goodSig, goodCert := ca.signChecksums(
		t,
		checksumsBody,
		sanURI,
		githubActionsOIDCIssuer,
		githubActionsOIDCIssuer,
		x509.ExtKeyUsageCodeSigning,
		false,
	)

	var (
		tagOverride       string
		tamperBinary      bool
		tamperChecksums   bool
		crossPortRedirect string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/jadmadi/Carbon-DeClaude-Scan/releases/latest":
			tag := "v0.2.0"
			if tagOverride != "" {
				tag = tagOverride
			}
			_, _ = fmt.Fprintf(w, `{"tag_name":%q,"html_url":"https://github.com/jadmadi/Carbon-DeClaude-Scan/releases/tag/v0.2.0","body":"- Faster Mach-O scanner"}`, tag)
		case "/jadmadi/Carbon-DeClaude-Scan/releases/download/v0.2.0/checksums.txt":
			if crossPortRedirect != "" {
				http.Redirect(w, r, crossPortRedirect, http.StatusFound)
				return
			}
			if tamperChecksums {
				_, _ = fmt.Fprintf(w, "%s  %s\n# tampered\n", goodHash, asset)
				return
			}
			_, _ = w.Write(checksumsBody)
		case "/jadmadi/Carbon-DeClaude-Scan/releases/download/v0.2.0/checksums.txt.sig":
			_, _ = w.Write(goodSig)
		case "/jadmadi/Carbon-DeClaude-Scan/releases/download/v0.2.0/checksums.txt.pem":
			_, _ = w.Write(goodCert)
		case "/jadmadi/Carbon-DeClaude-Scan/releases/download/v0.2.0/" + asset:
			if tamperBinary {
				_, _ = w.Write([]byte("CORRUPTED-PAYLOAD"))
				return
			}
			_, _ = w.Write(validPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var transportHits atomic.Int32
	customClient := &http.Client{
		Timeout: 1 * time.Second, // Deliberately < UpgradeTimeout to test Transport preservation (CDS-018)
		Transport: roundTripRecorder{
			base:   srv.Client().Transport,
			called: &transportHits,
		},
	}

	tmp := t.TempDir()
	target := filepath.Join(tmp, "carbon-declaude-scan")
	original := []byte("original-binary")
	if err := os.WriteFile(target, original, 0o755); err != nil {
		t.Fatalf("write target: %v", err)
	}

	opts := Options{
		Repo:          "jadmadi/Carbon-DeClaude-Scan",
		APIBaseURL:    srv.URL,
		DownloadBase:  srv.URL,
		CacheFilePath: filepath.Join(tmp, "cache.json"),
		HTTPClient:    customClient,
		FulcioRoots:   ca.roots,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Negative 1 (CDS-010): Path-traversal tag_name must be rejected before download.
	tagOverride = "v9.9.9-/../../../../../other/repo"
	if _, err := SelfUpgrade(ctx, "0.1.0", target, opts); err == nil {
		t.Fatal("expected error on path-traversal tag_name, got nil")
	}
	tagOverride = ""

	// Negative 2 (CDS-018): Untrusted redirect host/port must be blocked.
	otherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(checksumsBody)
	}))
	defer otherSrv.Close()
	crossPortRedirect = otherSrv.URL + "/checksums.txt"
	if _, err := SelfUpgrade(ctx, "0.1.0", target, opts); err == nil {
		t.Fatal("expected error on untrusted redirect target, got nil")
	}
	crossPortRedirect = ""

	// Negative 3 (CDS-009): Tampered checksums.txt must fail ECDSA verification.
	tamperChecksums = true
	if _, err := SelfUpgrade(ctx, "0.1.0", target, opts); err == nil {
		t.Fatal("expected error on tampered checksums.txt signature, got nil")
	}
	tamperChecksums = false

	// Negative 4: Tampered binary payload must fail SHA-256 verification and preserve original.
	tamperBinary = true
	if _, err := SelfUpgrade(ctx, "0.1.0", target, opts); err == nil {
		t.Fatal("expected error on tampered binary checksum, got nil")
	}
	afterFail, _ := os.ReadFile(target)
	if string(afterFail) != string(original) {
		t.Fatalf("original binary modified after failed checksum: got %q", string(afterFail))
	}
	tamperBinary = false

	// Negative 5 (CDS-022): Symlink target binary must be refused.
	symTarget := filepath.Join(tmp, "symlink-scan")
	if err := os.Symlink(target, symTarget); err == nil {
		if _, err := SelfUpgrade(ctx, "0.1.0", symTarget, opts); err == nil {
			t.Fatal("expected error when targetPath is a symlink, got nil")
		}
	}

	// Negative 6 (CDS-022): World-writable parent directory on Unix must be refused.
	if runtime.GOOS != "windows" {
		unsafeDir := filepath.Join(tmp, "world-writable")
		if err := os.MkdirAll(unsafeDir, 0o700); err != nil {
			t.Fatalf("mkdir unsafeDir: %v", err)
		}
		if err := os.Chmod(unsafeDir, 0o777); err != nil {
			t.Fatalf("chmod unsafeDir: %v", err)
		}
		unsafeBin := filepath.Join(unsafeDir, "carbon-declaude-scan")
		if err := os.WriteFile(unsafeBin, original, 0o755); err != nil {
			t.Fatalf("write unsafeBin: %v", err)
		}
		if _, err := SelfUpgrade(ctx, "0.1.0", unsafeBin, opts); err == nil {
			t.Fatal("expected error on world-writable upgrade directory, got nil")
		}

		if groups, gErr := os.Getgroups(); gErr == nil {
			for _, g := range groups {
				if g != os.Getgid() && g != os.Getuid() && g > 0 {
					sharedDir := filepath.Join(tmp, "shared-group-writable")
					if err := os.MkdirAll(sharedDir, 0o700); err == nil {
						if err := os.Chown(sharedDir, -1, g); err == nil && os.Chmod(sharedDir, 0o775) == nil {
							sharedBin := filepath.Join(sharedDir, "carbon-declaude-scan")
							_ = os.WriteFile(sharedBin, original, 0o755)
							if _, err := SelfUpgrade(ctx, "0.1.0", sharedBin, opts); err == nil {
								t.Fatal("expected error on shared group-writable upgrade directory, got nil")
							}
						}
					}
					break
				}
			}
		}
	}

	// Positive case: valid Fulcio signature + valid SHA-256 replaces binary atomically
	// while preserving custom HTTPClient.Transport (CDS-018).
	beforeTransportHits := transportHits.Load()
	ver, err := SelfUpgrade(ctx, "0.1.0", target, opts)
	if err != nil {
		t.Fatalf("SelfUpgrade failed: %v", err)
	}
	if ver != "0.2.0" {
		t.Fatalf("expected upgraded version 0.2.0, got %q", ver)
	}
	if transportHits.Load() <= beforeTransportHits {
		t.Fatal("custom HTTPClient.Transport was clobbered during SelfUpgrade")
	}
	afterOK, _ := os.ReadFile(target)
	if string(afterOK) != string(validPayload) {
		t.Fatalf("upgraded binary mismatch: got %q", string(afterOK))
	}
}

func TestStrictVersionParsingAndRedirectPolicy(t *testing.T) {
	badVersions := []string{
		"",
		"v0.2.0-rc.1",
		"0.2.0+build.5",
		"v9.9.9-/../../../../etc/passwd",
		"V0.2.0",
		"v+1.2.3",
		"1.2",
		"1.2.3.4",
		"v1.2.x",
	}
	for _, bad := range badVersions {
		if _, _, _, ok := parseTriplet(bad); ok {
			t.Errorf("parseTriplet(%q) unexpectedly succeeded", bad)
		}
		if IsNewer("0.1.0", bad) {
			t.Errorf("IsNewer(0.1.0, %q) unexpectedly returned true", bad)
		}
	}
	if !IsNewer("0.1.1", "v0.2.0") || !IsNewer("v0.1.1", "0.1.2") {
		t.Error("IsNewer rejected valid strict version upgrade")
	}

	client := secureHTTPClient(nil, CheckTimeout, Options{
		APIBaseURL:   "https://api.github.com",
		DownloadBase: "https://github.com",
	})
	originReq, _ := http.NewRequest(http.MethodGet, "https://github.com/jadmadi/Carbon-DeClaude-Scan/releases/download/v0.1.1/checksums.txt", nil)

	redirectCases := []struct {
		name      string
		targetURL string
		wantErr   bool
	}{
		{
			name:      "allow objects.githubusercontent.com over https",
			targetURL: "https://objects.githubusercontent.com/github-production-release-asset/asset",
			wantErr:   false,
		},
		{
			name:      "allow release-assets.githubusercontent.com over https",
			targetURL: "https://release-assets.githubusercontent.com/github-production-release-asset/asset",
			wantErr:   false,
		},
		{
			name:      "reject https to http downgrade on github.com",
			targetURL: "http://github.com/jadmadi/Carbon-DeClaude-Scan/releases/download/v0.1.1/checksums.txt",
			wantErr:   true,
		},
		{
			name:      "reject untrusted external host",
			targetURL: "https://evil.example.com/checksums.txt",
			wantErr:   true,
		},
		{
			name:      "reject non-standard port on github.com",
			targetURL: "https://github.com:8443/checksums.txt",
			wantErr:   true,
		},
	}
	for _, tc := range redirectCases {
		t.Run(tc.name, func(t *testing.T) {
			nextReq, err := http.NewRequest(http.MethodGet, tc.targetURL, nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			gotErr := client.CheckRedirect(nextReq, []*http.Request{originReq})
			if tc.wantErr && gotErr == nil {
				t.Errorf("expected redirect error for %s, got nil", tc.targetURL)
			}
			if !tc.wantErr && gotErr != nil {
				t.Errorf("unexpected redirect error for %s: %v", tc.targetURL, gotErr)
			}
		})
	}
}

func TestCachePathAndLoadStateGuards(t *testing.T) {
	tmp := t.TempDir()

	// Relative XDG_CACHE_HOME must be ignored; unset HOME must return "" rather than /tmp (CDS-020).
	t.Setenv("XDG_CACHE_HOME", "relative-cache-dir")
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	if got := DefaultCachePath(); got != "" {
		// Note: on systems where os.UserHomeDir falls back beyond HOME, ensure it is never os.TempDir().
		if strings.HasPrefix(got, os.TempDir()) || !filepath.IsAbs(got) {
			t.Fatalf("DefaultCachePath() returned unsafe path %q", got)
		}
	}

	absXDG := filepath.Join(tmp, "xdg")
	t.Setenv("XDG_CACHE_HOME", absXDG)
	wantPath := filepath.Join(absXDG, "carbon-declaude-scan", "update_check.json")
	if got := DefaultCachePath(); got != wantPath {
		t.Fatalf("DefaultCachePath() = %q, want %q", got, wantPath)
	}

	// Empty path SaveState must be a no-op and LoadState("") must error cleanly.
	if err := SaveState("", State{LatestVersion: "0.2.0"}); err != nil {
		t.Fatalf("SaveState empty path failed: %v", err)
	}
	if _, err := LoadState(""); err == nil {
		t.Fatal("expected error from LoadState(\"\"), got nil")
	}

	// Oversized (>64 KiB) cache file must be rejected (CDS-019).
	hugePath := filepath.Join(tmp, "huge.json")
	hugeBody := []byte(`{"latest_version":"` + strings.Repeat("a", maxCacheBytes+10) + `"}`)
	if err := os.WriteFile(hugePath, hugeBody, 0o600); err != nil {
		t.Fatalf("write hugePath: %v", err)
	}
	if _, err := LoadState(hugePath); err == nil {
		t.Fatal("expected error on >64 KiB update cache, got nil")
	}

	// Symlink cache file must be rejected (O_NOFOLLOW).
	realCache := filepath.Join(tmp, "real.json")
	if err := SaveState(realCache, State{LatestVersion: "0.2.0"}); err != nil {
		t.Fatalf("SaveState realCache: %v", err)
	}
	symCache := filepath.Join(tmp, "sym.json")
	if err := os.Symlink(realCache, symCache); err == nil {
		if _, err := LoadState(symCache); err == nil {
			t.Fatal("expected LoadState to reject symlinked cache file, got nil")
		}
		if err := SaveState(symCache, State{LatestVersion: "0.2.0"}); err == nil {
			t.Fatal("expected SaveState to reject symlinked cache destination, got nil")
		}
	}

	// World-writable cache file on Unix must be rejected.
	if runtime.GOOS != "windows" {
		worldCache := filepath.Join(tmp, "world.json")
		if err := SaveState(worldCache, State{LatestVersion: "0.2.0"}); err != nil {
			t.Fatalf("SaveState worldCache: %v", err)
		}
		if err := os.Chmod(worldCache, 0o666); err != nil {
			t.Fatalf("chmod worldCache: %v", err)
		}
		if _, err := LoadState(worldCache); err == nil {
			t.Fatal("expected LoadState to reject world-writable cache file, got nil")
		}
	}
}

func TestStrictLookupChecksum(t *testing.T) {
	goodHash := strings.Repeat("a1", 32)
	otherHash := strings.Repeat("b2", 32)
	asset := "carbon-declaude-scan-linux-amd64"

	validManifest := fmt.Sprintf("# carbon-declaude-scan-linux-amd64 comment header\n\n%s  %s\n%s  *carbon-declaude-scan.sh\n", goodHash, asset, otherHash)
	got, err := lookupChecksum(validManifest, asset)
	if err != nil || got != goodHash {
		t.Fatalf("lookupChecksum valid failed: got=%q err=%v", got, err)
	}

	badCases := []struct {
		name     string
		manifest string
	}{
		{
			name:     "subdirectory path collision rejected without filepath.Base",
			manifest: fmt.Sprintf("%s  subdir/%s\n", goodHash, asset),
		},
		{
			name:     "duplicate asset entries rejected",
			manifest: fmt.Sprintf("%s  %s\n%s  %s\n", goodHash, asset, otherHash, asset),
		},
		{
			name:     "short non-64-char hash rejected",
			manifest: fmt.Sprintf("deadbeef  %s\n", asset),
		},
		{
			name:     "non-hex 64-char digest rejected",
			manifest: fmt.Sprintf("%s  %s\n", strings.Repeat("zz", 32), asset),
		},
		{
			name:     "extra trailing column rejected",
			manifest: fmt.Sprintf("%s  %s  extra\n", goodHash, asset),
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := lookupChecksum(tc.manifest, asset); err == nil {
				t.Errorf("expected lookupChecksum error for %s, got nil", tc.name)
			}
		})
	}
}
