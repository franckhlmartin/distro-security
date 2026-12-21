package tests

import (
	"math"
	"testing"

	"github.com/franckhlmartin/distro-security/internal/survival"
)

func almostEq(a, b, tol float64) bool {
	return math.Abs(a-b) <= tol
}

// Kleinbaum & Klein 6-MP worked example (21 patients in treatment group):
// Events: 6, 6, 6, 7, 10, 13, 16, 22, 23 (9 events)
// Censored: 6, 9, 10, 11, 17, 19, 20, 25, 32, 32, 34, 35 (12 censored)
func TestKleinbaumKlein6MP(t *testing.T) {
	samples := []survival.Sample{
		{Days: 6, Event: true}, {Days: 6, Event: true}, {Days: 6, Event: true}, {Days: 6, Event: false},
		{Days: 7, Event: true}, {Days: 9, Event: false}, {Days: 10, Event: true}, {Days: 10, Event: false},
		{Days: 11, Event: false}, {Days: 13, Event: true}, {Days: 16, Event: true}, {Days: 17, Event: false},
		{Days: 19, Event: false}, {Days: 20, Event: false}, {Days: 22, Event: true}, {Days: 23, Event: true},
		{Days: 25, Event: false}, {Days: 32, Event: false}, {Days: 32, Event: false}, {Days: 34, Event: false}, {Days: 35, Event: false},
	}
	res := survival.Estimate(samples)
	if res.N != 21 || res.Events != 9 {
		t.Fatalf("got N=%d Events=%d, want 21/9", res.N, res.Events)
	}
	want := []struct {
		day  int
		surv float64
		se   float64
	}{
		{6, 0.857143, 0.076360},
		{7, 0.806723, 0.086942},
		{10, 0.752941, 0.096348},
		{13, 0.690196, 0.106810},
		{16, 0.627451, 0.114054},
		{22, 0.537815, 0.128234},
		{23, 0.448179, 0.134594},
	}
	if len(res.Points) != len(want) {
		t.Fatalf("got %d points, want %d", len(res.Points), len(want))
	}
	for i, w := range want {
		got := res.Points[i]
		if got.Day != w.day {
			t.Errorf("pt[%d] day=%d want %d", i, got.Day, w.day)
		}
		if !almostEq(got.Survival, w.surv, 1e-4) {
			t.Errorf("day %d surv=%.6f want %.6f", w.day, got.Survival, w.surv)
		}
		if !almostEq(got.SE, w.se, 1e-4) {
			t.Errorf("day %d se=%.6f want %.6f", w.day, got.SE, w.se)
		}
	}
	if res.P50.Status != "ok" || res.P50.Value == nil || *res.P50.Value != 23 {
		t.Errorf("got p50=%+v, want ok 23", res.P50)
	}
	// Golden log-log 95% CI check at day 6 (S = 18/21, SE = 0.076360).
	if !almostEq(res.Points[0].Low95, 0.6197, 1e-3) || !almostEq(res.Points[0].High95, 0.9516, 1e-3) {
		t.Errorf("day 6 log-log CI = [%.4f, %.4f], want [0.6197, 0.9516]", res.Points[0].Low95, res.Points[0].High95)
	}
}

func TestAllFixedAtDay10(t *testing.T) {
	samples := make([]survival.Sample, 20)
	for i := range samples {
		samples[i] = survival.Sample{Days: 10, Event: true}
	}
	res := survival.Estimate(samples)
	for name, p := range map[string]survival.Percentile{"p50": res.P50, "p90": res.P90, "p95": res.P95, "p99": res.P99} {
		if p.Status != "ok" || p.Value == nil || *p.Value != 10 {
			t.Errorf("%s = %+v, want ok 10", name, p)
		}
	}
}

func TestAllCensoredAtDay30(t *testing.T) {
	samples := make([]survival.Sample, 15)
	for i := range samples {
		samples[i] = survival.Sample{Days: 30, Event: false}
	}
	res := survival.Estimate(samples)
	if res.N != 15 {
		t.Fatalf("N=%d want 15", res.N)
	}
	for name, p := range map[string]survival.Percentile{"p50": res.P50, "p90": res.P90, "p95": res.P95, "p99": res.P99} {
		if p.Status != "insufficient" {
			t.Errorf("%s = %+v, want insufficient", name, p)
		}
	}
}

func TestHalfFixedHalfCensored(t *testing.T) {
	var samples []survival.Sample
	for i := 0; i < 10; i++ {
		samples = append(samples, survival.Sample{Days: 5, Event: true})
		samples = append(samples, survival.Sample{Days: 100, Event: false})
	}
	res := survival.Estimate(samples)
	if res.N != 20 {
		t.Fatalf("N=%d want 20", res.N)
	}
	if res.P50.Status != "ok" || *res.P50.Value != 5 {
		t.Errorf("p50 = %+v, want ok 5", res.P50)
	}
	if res.P90.Status != "insufficient" {
		t.Errorf("p90 = %+v, want insufficient", res.P90)
	}
}

func TestTruncationAtMinRisk(t *testing.T) {
	// 100 rows => MinRisk = min(10, ceil(5)) = 5.
	// 95 fixed at day 10 (S=0.05), 1 censored at day 15 (at risk drops to 4), 4 fixed at day 20 (S=0).
	var samples []survival.Sample
	for i := 0; i < 95; i++ {
		samples = append(samples, survival.Sample{Days: 10, Event: true})
	}
	samples = append(samples, survival.Sample{Days: 15, Event: false})
	for i := 0; i < 4; i++ {
		samples = append(samples, survival.Sample{Days: 20, Event: true})
	}
	res := survival.Estimate(samples)
	if res.MinRisk != 5 {
		t.Fatalf("MinRisk=%d want 5", res.MinRisk)
	}
	if res.P50.Status != "ok" || *res.P50.Value != 10 {
		t.Errorf("p50=%+v want ok 10", res.P50)
	}
	if res.P99.Status != "insufficient" {
		t.Errorf("p99=%+v want insufficient (risk set 4 < 5 at crossing)", res.P99)
	}
}

func TestComparePercentiles(t *testing.T) {
	ip := func(v int) *int { return &v }
	a := survival.Percentile{Status: "ok", Value: ip(5), Low: ip(3), High: ip(7)}
	b := survival.Percentile{Status: "ok", Value: ip(12), Low: ip(10), High: ip(15)}
	c := survival.Percentile{Status: "ok", Value: ip(8), Low: ip(6), High: ip(11)}

	if d := survival.ComparePercentiles(a, b); d.Direction != "improved" {
		t.Errorf("a vs b: got %+v want improved", d)
	}
	if d := survival.ComparePercentiles(b, a); d.Direction != "regressed" {
		t.Errorf("b vs a: got %+v want regressed", d)
	}
	if d := survival.ComparePercentiles(a, c); d.Direction != "flat" {
		t.Errorf("a vs c: got %+v want flat", d)
	}
}
