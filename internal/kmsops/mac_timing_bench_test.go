package kmsops

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zystem/hsmgate/internal/backend"
	"github.com/zystem/hsmgate/internal/config"
	"github.com/zystem/hsmgate/internal/gate"
	"github.com/zystem/hsmgate/internal/policy"
)

// fiveVersions is a service with one MAC key of five versions on a software token.
func fiveVersions(t testing.TB, cacheSeconds int) *Service {
	dir := t.TempDir()
	var keys, versions []string
	for i := 1; i <= 5; i++ {
		n := "m" + strconv.Itoa(i)
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, []byte(strings.Repeat(strconv.Itoa(i), 64)), 0o600); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, n+": "+p)
		versions = append(versions, "{token: soft, label: "+n+"}")
	}
	cfg, err := config.Parse([]byte("kmsjson: {enabled: false, mac_cache_seconds: " + strconv.Itoa(cacheSeconds) + "}\n" +
		"tokens: [{name: soft, type: soft, keys: {" + strings.Join(keys, ", ") + "}}]\n" +
		"keys: {mac: {kmsgrpc: true, kmsjson_usage: generate_verify_mac, versions: [" + strings.Join(versions, ", ") + "], aad: {mode: fixed}}}\n" +
		"clients: [{name: app, identity: {cn: app}, keys: {mac: {ops: [generate_mac, verify_mac]}}}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	soft, err := backend.NewSoft(cfg.Tokens[0].Keys)
	if err != nil {
		t.Fatal(err)
	}
	return &Service{Face: "kmsgrpc", Cfg: cfg, Tokens: map[string]backend.Token{"soft": soft}, Policy: policy.New(cfg, nil), Gate: gate.New(4, time.Second), Macs: NewMacCache()}
}

// How long a MacVerify takes by which version matches, when the call names none and when it names it (docs/threat-model.md, "Timing of a MAC check that names no version").
// The p5, p50 and p95 of the calls are reported beside the mean.
func BenchmarkMacVerifyByVersion(b *testing.B) {
	msg := make([]byte, 256)
	for _, cache := range []struct {
		name    string
		seconds int
	}{{"nocache", 0}, {"cache", 600}} {
		s := fiveVersions(b, cache.seconds)
		macs := map[int][]byte{}
		for v := 1; v <= 5; v++ {
			m, _, e := s.MacGenerate(bg, "app", "mac", v, msg)
			if e != nil {
				b.Fatal(e)
			}
			macs[v] = m
		}
		run := func(name string, ver int, mac []byte, want bool) {
			b.Run(cache.name+"/"+name, func(b *testing.B) {
				took := make([]time.Duration, 0, b.N)
				for i := 0; i < b.N; i++ {
					start := time.Now()
					ok, e := s.MacVerify(bg, "app", "mac", ver, msg, mac)
					took = append(took, time.Since(start))
					if e != nil || ok != want {
						b.Fatal(ok, e)
					}
				}
				slices.Sort(took)
				for _, p := range []int{5, 50, 95} {
					b.ReportMetric(float64(took[(len(took)-1)*p/100].Nanoseconds())/1000, "p"+strconv.Itoa(p)+"-µs")
				}
			})
		}
		for v := 5; v >= 1; v-- {
			run("unnamed/match=v"+strconv.Itoa(v), 0, macs[v], true)
		}
		run("unnamed/refused", 0, make([]byte, 32), false)
		run("named/match=v5", 5, macs[5], true)
		run("named/match=v1", 1, macs[1], true)
		run("named/refused", 1, make([]byte, 32), false)
	}
}
