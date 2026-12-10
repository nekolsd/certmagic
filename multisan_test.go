package certmagic

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"
	"go.uber.org/zap"
	"golang.org/x/crypto/ocsp"
)

type multiSANTestIssuer struct {
	key       string
	reverse   bool
	notBefore time.Time
	requests  [][]string
}

func (i *multiSANTestIssuer) IssuerKey() string { return cmp.Or(i.key, "offline-audit") }

func (i *multiSANTestIssuer) Issue(_ context.Context, csr *x509.CertificateRequest) (*IssuedCertificate, error) {
	i.requests = append(i.requests, slices.Clone(csr.DNSNames))
	names := slices.Clone(csr.DNSNames)
	if i.reverse {
		slices.Reverse(names)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	notBefore := i.notBefore
	if notBefore.IsZero() {
		notBefore = time.Now().Add(-time.Hour)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(int64(len(i.requests))),
		DNSNames:     names,
		IPAddresses:  csr.IPAddresses,
		NotBefore:    notBefore,
		NotAfter:     notBefore.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, csr.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &IssuedCertificate{Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), Metadata: acme.Certificate{}}, nil
}

func (*multiSANTestIssuer) GetRenewalInfo(context.Context, Certificate) (acme.RenewalInfo, error) {
	next := time.Now().Add(time.Hour)
	return acme.RenewalInfo{RetryAfter: &next, SelectedTime: next}, nil
}

func newMultiSANTestConfig(t *testing.T, storage Storage, issuer *multiSANTestIssuer, mapping map[string][]string) *Config {
	t.Helper()
	var cfg *Config
	cache := NewCache(CacheOptions{
		GetConfigForCert: func(Certificate) (*Config, error) { return cfg, nil },
		Logger:           zap.NewNop(),
	})
	t.Cleanup(cache.Stop)
	cfg = New(cache, Config{
		Issuers: []Issuer{issuer}, Storage: storage,
		Logger: zap.NewNop(), DisableARI: true,
		SubjectToSANs: mapping,
	})
	return cfg
}

func TestMultiSANSubjectSelection(t *testing.T) {
	for _, test := range []struct {
		name     string
		mapping  map[string][]string
		subjects []string
		want     [][]string
	}{
		{
			name:     "extra before normalized and duplicate primary",
			mapping:  map[string][]string{" EXAMPLE.COM ": {"www.example.com"}},
			subjects: []string{"www.example.com", "EXAMPLE.COM", "example.com"},
			want:     [][]string{{"example.com", "www.example.com"}},
		},
		{
			name:     "primary not requested",
			mapping:  map[string][]string{"example.com": {"www.example.com"}},
			subjects: []string{"www.example.com"},
			want:     [][]string{{"www.example.com"}},
		},
		{
			name:     "primary also appears as another certificate's SAN",
			mapping:  map[string][]string{"example.com": {"www.example.com"}, "www.example.com": {"api.example.com"}},
			subjects: []string{"example.com", "www.example.com"},
			want:     [][]string{{"example.com", "www.example.com"}, {"www.example.com", "api.example.com"}},
		},
		{
			name:     "unrelated subject",
			mapping:  map[string][]string{"example.com": {"www.example.com"}},
			subjects: []string{"other.example.com"},
			want:     [][]string{{"other.example.com"}},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			i := new(multiSANTestIssuer)
			cfg := newMultiSANTestConfig(t, &FileStorage{Path: t.TempDir()}, i, test.mapping)
			if err := cfg.ManageSync(context.Background(), test.subjects); err != nil {
				t.Fatal(err)
			}
			if !slices.EqualFunc(i.requests, test.want, slices.Equal[[]string]) {
				t.Fatalf("issued CSRs=%v, want %v", i.requests, test.want)
			}
		})
	}
}

func TestMultiSANDuplicatePrimary(t *testing.T) {
	i := new(multiSANTestIssuer)
	cfg := newMultiSANTestConfig(t, &FileStorage{Path: t.TempDir()}, i, map[string][]string{"example.com": {"example.com"}})
	if err := cfg.ManageSync(context.Background(), []string{"example.com", "example.com"}); err != nil {
		t.Fatal(err)
	}
	if len(i.requests) != 1 {
		t.Fatalf("duplicate primary suppressed all certificate issuance: CSRs=%v", i.requests)
	}
}

func TestMultiSANAddDomainAfterRestart(t *testing.T) {
	storage := &FileStorage{Path: t.TempDir()}
	i := new(multiSANTestIssuer)
	old := newMultiSANTestConfig(t, storage, i, nil)
	if err := old.ManageSync(context.Background(), []string{"example.com"}); err != nil {
		t.Fatal(err)
	}
	// A fresh cache models a process restart with the same storage directory.
	cfg := newMultiSANTestConfig(t, storage, i, map[string][]string{"example.com": {"www.example.com"}})
	if err := cfg.ManageSync(context.Background(), []string{"example.com", "www.example.com"}); err != nil {
		t.Fatal(err)
	}
	cert, err := cfg.loadManagedCertificate(t.Context(), "example.com", cfg.groundTruthStorage())
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.Leaf.VerifyHostname("www.example.com"); err != nil {
		t.Fatalf("new configured SAN still uncovered after restart: %v; issued CSRs=%v", err, i.requests)
	}
}

func TestMultiSANRenewalKey(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		label := "CSR order"
		if reverse {
			label = "CA reordered SANs"
		}
		t.Run(label, func(t *testing.T) {
			i := &multiSANTestIssuer{reverse: reverse}
			cfg := newMultiSANTestConfig(t, &FileStorage{Path: t.TempDir()}, i, map[string][]string{"example.com": {"www.example.com"}})
			if err := cfg.ManageSync(context.Background(), []string{"example.com", "www.example.com"}); err != nil {
				t.Fatal(err)
			}
			cert, err := cfg.loadManagedCertificate(t.Context(), "example.com", cfg.groundTruthStorage())
			if err != nil {
				t.Fatal(err)
			}
			// Exercise the actual renewal and cache reload path.
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := cfg.forceRenew(ctx, cfg.Logger, cert); err != nil {
				t.Fatalf("automatic renewal key %q no longer matches primary storage key: %v", cert.Names[0], err)
			}
		})
	}
}

func TestMultiSANIPPrimaryRenewal(t *testing.T) {
	i := new(multiSANTestIssuer)
	cfg := newMultiSANTestConfig(t, &FileStorage{Path: t.TempDir()}, i, map[string][]string{"192.0.2.1": {"example.com"}})
	if err := cfg.ManageSync(context.Background(), []string{"192.0.2.1", "example.com"}); err != nil {
		t.Fatal(err)
	}
	cert, err := cfg.loadManagedCertificate(t.Context(), "192.0.2.1", cfg.groundTruthStorage())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := cfg.forceRenew(ctx, cfg.Logger, cert); err != nil {
		t.Fatalf("IP primary changed to DNS SAN for automatic renewal: names=%v, err=%v", cert.Names, err)
	}
}

func TestMultiSANAddDomainWithSharedCache(t *testing.T) {
	i := new(multiSANTestIssuer)
	old := newMultiSANTestConfig(t, &FileStorage{Path: t.TempDir()}, i, nil)
	ctx := context.Background()
	if err := old.ManageSync(ctx, []string{"example.com"}); err != nil {
		t.Fatal(err)
	}
	cfg := New(old.certCache, *old)
	cfg.SubjectToSANs = map[string][]string{"example.com": {"www.example.com"}}
	if err := cfg.ManageSync(ctx, []string{"example.com"}); err != nil {
		t.Fatal(err)
	}
	certs := cfg.certCache.getAllMatchingCerts("www.example.com")
	if len(certs) != 1 || certs[0].NeedsRenewal(cfg) || len(i.requests) != 2 {
		t.Fatalf("updated SAN missing from shared cache or renewal repeated: certs=%v requests=%v", certs, i.requests)
	}
	if err := cfg.ManageSync(ctx, []string{"example.com"}); err != nil {
		t.Fatal(err)
	}
	if len(i.requests) != 2 {
		t.Fatalf("unchanged SAN configuration issued again: %v", i.requests)
	}
}

func TestMultiSANMaintenanceStorageKey(t *testing.T) {
	i := &multiSANTestIssuer{reverse: true}
	cfg := newMultiSANTestConfig(t, &FileStorage{Path: t.TempDir()}, i, map[string][]string{"example.com": {"www.example.com"}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := cfg.ManageSync(ctx, []string{"example.com"}); err != nil {
		t.Fatal(err)
	}
	cert, err := cfg.loadManagedCertificate(ctx, "example.com", cfg.groundTruthStorage())
	if err != nil {
		t.Fatal(err)
	}
	if needs, err := cfg.managedCertInStorageNeedsRenewal(ctx, cert); err != nil || needs {
		t.Fatalf("unexpected storage renewal decision: needs=%v err=%v", needs, err)
	}
	updated, _, err := cfg.updateARI(ctx, cert, cfg.Logger)
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := cfg.loadStoredACMECertificateMetadata(ctx, updated)
	if err != nil || metadata.RenewalInfo == nil || metadata.RenewalInfo.RetryAfter == nil {
		t.Fatalf("ARI was not persisted under the primary key: metadata=%+v err=%v", metadata, err)
	}
	if cfg.Storage.Exists(ctx, StorageKeys.SiteMeta(i.IssuerKey(), "www.example.com")) {
		t.Fatal("ARI created a second metadata file under the reordered SAN")
	}
	cert.ocsp = &ocsp.Response{Status: ocsp.Revoked, RevocationReason: acme.ReasonKeyCompromise}
	if _, err := cfg.forceRenew(ctx, cfg.Logger, cert); err != nil {
		t.Fatal(err)
	}
	if !cfg.Storage.Exists(ctx, StorageKeys.SitePrivateKey(i.IssuerKey(), "example.com")+".compromised") {
		t.Fatal("compromised primary private key was not archived")
	}
}

func TestMultiSANCertificateCoverage(t *testing.T) {
	leaf := &x509.Certificate{DNSNames: []string{"*.example.com", "xn--bcher-kva.example"}, IPAddresses: []net.IP{net.ParseIP("192.0.2.1")}}
	for _, tt := range []struct {
		name string
		want bool
	}{
		{"www.example.com", true}, {"*.example.com", true},
		{"*.www.example.com", false}, {"example.com", false},
		{"bücher.example", true}, {"192.0.2.1", true}, {"192.0.2.2", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := new(Config).certificateCoversSubject(leaf, tt.name); got != tt.want {
				t.Fatalf("coverage=%v, want %v", got, tt.want)
			}
		})
	}
}

func TestMultiSANLoadFirstUsableCertLooksPastUncoveredCert(t *testing.T) {
	ctx := t.Context()
	storage := &FileStorage{Path: t.TempDir()}
	now := time.Now()
	preferred := &multiSANTestIssuer{key: "preferred", notBefore: now.Add(-2 * time.Hour)}
	fallback := &multiSANTestIssuer{key: "fallback", notBefore: now.Add(-time.Hour)}

	// Preferred issuer holds an older single-SAN cert that does not cover www.example.com.
	oldCfg := newMultiSANTestConfig(t, storage, preferred, nil)
	if err := oldCfg.ManageSync(ctx, []string{"example.com"}); err != nil {
		t.Fatal(err)
	}
	// Fallback issuer holds a newer multi-SAN cert covering both subjects.
	fbCfg := newMultiSANTestConfig(t, storage, fallback, map[string][]string{"example.com": {"www.example.com"}})
	if err := fbCfg.ManageSync(ctx, []string{"example.com"}); err != nil {
		t.Fatal(err)
	}

	cfg := newMultiSANTestConfig(t, storage, preferred, map[string][]string{"example.com": {"www.example.com"}})
	cfg.Issuers = []Issuer{preferred, fallback}
	cfg.LoadFirstUsableCert = true

	certRes, err := cfg.loadCertResourceAnyIssuer(ctx, "example.com", cfg.Storage)
	if err != nil {
		t.Fatal(err)
	}
	if certRes.issuerKey != fallback.IssuerKey() {
		t.Fatalf("expected fallback multi-SAN cert %q, got %q", fallback.IssuerKey(), certRes.issuerKey)
	}
}

func TestMultiSANLocalCacheRefreshesUncoveredCert(t *testing.T) {
	ctx := t.Context()
	storage := &FileStorage{Path: t.TempDir()}
	local := &FileStorage{Path: t.TempDir()}
	issuer := &multiSANTestIssuer{}

	// Seed both Storage and LocalCache with a single-SAN cert.
	seedCfg := newMultiSANTestConfig(t, storage, issuer, nil)
	seedCfg.LocalCache = local
	if err := seedCfg.ManageSync(ctx, []string{"example.com"}); err != nil {
		t.Fatal(err)
	}

	// Another instance updates Storage directly with a multi-SAN cert.
	peerCfg := newMultiSANTestConfig(t, storage, issuer, map[string][]string{"example.com": {"www.example.com"}})
	if err := peerCfg.RenewCertSync(ctx, "example.com", true); err != nil {
		t.Fatal(err)
	}

	// Reading through LocalCache with multi-SAN config must detect missing SAN coverage
	// and refresh from authoritative Storage.
	cfg := newMultiSANTestConfig(t, storage, issuer, map[string][]string{"example.com": {"www.example.com"}})
	cfg.LocalCache = local
	cert, err := cfg.CacheManagedCertificate(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.Leaf.VerifyHostname("www.example.com"); err != nil {
		t.Fatalf("local cache returned stale single-SAN cert instead of refreshing from storage: %v", err)
	}
}

func TestMultiSANIssuerChangeRenewalPreservesSANs(t *testing.T) {
	ctx := t.Context()
	storage := &FileStorage{Path: t.TempDir()}
	oldIssuer := &multiSANTestIssuer{key: "old-issuer", reverse: true}
	newIssuer := &multiSANTestIssuer{key: "new-issuer", reverse: true}

	oldCfg := newMultiSANTestConfig(t, storage, oldIssuer, map[string][]string{"example.com": {"www.example.com"}})
	if err := oldCfg.ManageSync(ctx, []string{"example.com"}); err != nil {
		t.Fatal(err)
	}
	oldCert, err := oldCfg.loadManagedCertificate(ctx, "example.com", oldCfg.groundTruthStorage())
	if err != nil {
		t.Fatal(err)
	}

	// Switch configured issuer while renewing the existing managed certificate.
	newCfg := newMultiSANTestConfig(t, storage, newIssuer, map[string][]string{"example.com": {"www.example.com"}})
	newCfg.certCache.cacheCertificate(oldCert)
	if err := newCfg.renewCertOnce(ctx, oldCert.managedSubject(), false); err != nil {
		t.Fatal(err)
	}
	reloaded, err := newCfg.reloadManagedCertificate(ctx, oldCert)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.issuerKey != newIssuer.IssuerKey() {
		t.Fatalf("issuerKey=%q, want %q", reloaded.issuerKey, newIssuer.IssuerKey())
	}
	if !slices.EqualFunc(newIssuer.requests, [][]string{{"example.com", "www.example.com"}}, slices.Equal[[]string]) {
		t.Fatalf("new issuer CSRs=%v, want [[example.com www.example.com]]", newIssuer.requests)
	}
	if err := reloaded.Leaf.VerifyHostname("www.example.com"); err != nil {
		t.Fatalf("renewed cert from new issuer missing extra SAN: %v", err)
	}
}
