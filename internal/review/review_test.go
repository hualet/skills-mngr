package review

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"skills-mngr/internal/manager"
	"skills-mngr/internal/policy"
)

type recorder struct {
	allowed [][]string
	denied  [][]string
	failOn  string
}

func (r *recorder) decider() Decider {
	return Decider{
		Allow: func(names []string) error {
			if r.failOn == "allow" {
				return errors.New("allow failed")
			}
			r.allowed = append(r.allowed, names)
			return nil
		},
		Deny: func(names []string) error {
			if r.failOn == "deny" {
				return errors.New("deny failed")
			}
			r.denied = append(r.denied, names)
			return nil
		},
	}
}

func entries(names ...policy.State) []manager.Entry {
	var out []manager.Entry
	for i, state := range names {
		out = append(out, manager.Entry{Name: string(rune('a' + i)), State: state, Kind: "dir"})
	}
	return out
}

func run(t *testing.T, answers string, ents []manager.Entry, rec *recorder) (Stats, string, error) {
	t.Helper()
	in := bufio.NewReader(strings.NewReader(answers))
	var out bytes.Buffer
	st, err := Run(in, &out, ents, rec.decider())
	return st, out.String(), err
}

func TestReviewAsksOnlyAboutPending(t *testing.T) {
	rec := &recorder{}
	ents := entries(policy.Pending, policy.Allowed, policy.Denied, policy.Pending)
	st, out, err := run(t, "y\nn\n", ents, rec)
	if err != nil {
		t.Fatal(err)
	}
	if st.Allowed != 1 || st.Denied != 1 {
		t.Errorf("stats = %+v, want 1 allowed and 1 denied", st)
	}
	if strings.Contains(out, "名称：b") || strings.Contains(out, "名称：c") {
		t.Errorf("already decided entries were offered again:\n%s", out)
	}
	if !strings.Contains(out, "共 2 项待审") {
		t.Errorf("pending count missing from output:\n%s", out)
	}
}

func TestAllowAllTheRest(t *testing.T) {
	rec := &recorder{}
	ents := entries(policy.Pending, policy.Pending, policy.Pending, policy.Pending)
	// Skip the first, then approve everything that is left.
	st, _, err := run(t, "s\na\n", ents, rec)
	if err != nil {
		t.Fatal(err)
	}
	if st.Allowed != 3 {
		t.Errorf("allowed %d, want 3", st.Allowed)
	}
	if len(rec.allowed) != 1 || len(rec.allowed[0]) != 3 {
		t.Errorf("allow calls = %v, want one call with the 3 remaining names", rec.allowed)
	}
	for _, names := range rec.allowed {
		for _, n := range names {
			if n == "a" {
				t.Errorf("the skipped entry %q was approved too", n)
			}
		}
	}
}

func TestQuitKeepsTheRestPending(t *testing.T) {
	rec := &recorder{}
	ents := entries(policy.Pending, policy.Pending)
	st, _, err := run(t, "y\nq\n", ents, rec)
	if err != nil {
		t.Fatal(err)
	}
	if st.Allowed != 1 || len(rec.allowed) != 1 {
		t.Errorf("stats %+v, calls %v: only the first entry may be decided", st, rec.allowed)
	}
}

func TestInvalidAnswerIsAskedAgain(t *testing.T) {
	rec := &recorder{}
	ents := entries(policy.Pending)
	if _, _, err := run(t, "maybe\ny\n", ents, rec); err != nil {
		t.Fatal(err)
	}
	if len(rec.allowed) != 1 || len(rec.allowed[0]) != 1 {
		t.Errorf("allow calls = %v, want exactly one", rec.allowed)
	}
}

func TestEmptyLineSkips(t *testing.T) {
	rec := &recorder{}
	ents := entries(policy.Pending, policy.Pending)
	st, _, err := run(t, "\ny\n", ents, rec)
	if err != nil {
		t.Fatal(err)
	}
	if st.Allowed != 1 || rec.allowed[0][0] != "b" {
		t.Errorf("stats %+v calls %v: the empty line should skip a", st, rec.allowed)
	}
}

func TestEndOfInputStopsReview(t *testing.T) {
	rec := &recorder{}
	ents := entries(policy.Pending, policy.Pending)
	// One answer, then the input ends.
	st, _, err := run(t, "n\n", ents, rec)
	if !errors.Is(err, io.EOF) {
		t.Fatalf("err = %v, want io.EOF", err)
	}
	if st.Denied != 1 || len(rec.denied) != 1 {
		t.Errorf("the answer given before the end must still count: %+v %v", st, rec.denied)
	}
}

func TestFailedDecisionIsReported(t *testing.T) {
	rec := &recorder{failOn: "allow"}
	ents := entries(policy.Pending)
	if _, _, err := run(t, "y\n", ents, rec); err == nil || err == io.EOF {
		t.Fatalf("err = %v, want the failure of the allow call", err)
	}
}

func TestNothingPending(t *testing.T) {
	rec := &recorder{}
	ents := entries(policy.Allowed)
	_, out, err := run(t, "", ents, rec)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "没有待审的条目") || len(rec.allowed)+len(rec.denied) != 0 {
		t.Errorf("out = %q, calls %v %v", out, rec.allowed, rec.denied)
	}
}

func TestDetailShowsWhatThereIsToDecide(t *testing.T) {
	decided := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	rec := &recorder{}
	ents := []manager.Entry{{
		Name: "pdf", State: policy.Pending, Kind: "dir", Files: 3, Size: 2048,
		ModTime: decided, DecidedAt: &decided, Description: "PDF tools",
	}}
	_, out, err := run(t, "q\n", ents, rec)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"名称：pdf", "类型：目录", "3 个文件", "描述：PDF tools", "决定时间"} {
		if !strings.Contains(out, want) {
			t.Errorf("detail lacks %q:\n%s", want, out)
		}
	}
}
