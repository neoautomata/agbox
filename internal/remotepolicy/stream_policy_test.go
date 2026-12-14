package remotepolicy

import (
	"testing"
)

func TestStreamingPolicyMutualExclusionAndUnifiedLoad(t *testing.T) {
	// Reject stream=true combined with output_review=true.
	bad := []byte(`{
		"version": 1,
		"rules": [{
			"id": "bad-stream",
			"action": "allow",
			"stream": true,
			"output_review": true,
			"executables": ["pytest"],
			"args": {"allow_any_args": true}
		}]
	}`)
	if _, _, err := Parse(bad); err == nil {
		t.Fatal("expected Parse error when combining stream=true and output_review=true")
	}

	// Valid streaming allow rule requires allow_stdin=true.
	good := []byte(`{
		"version": 1,
		"default_action": "ask",
		"per_run_output_review": "ask_only",
		"rules": [{
			"id": "allow-pytest-stream",
			"action": "allow",
			"stream": true,
			"allow_stdin": true,
			"executables": ["pytest"],
			"args": {"allow_any_args": true}
		}]
	}`)
	p, _, err := Parse(good)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	// Streaming allow matches when Stream=true and allow_stdin=true.
	dec := Evaluate(p, EvalInput{Executable: "pytest", Args: []string{"-q"}, Stream: true}, nil)
	if dec.Action != ActionAllow || !dec.Stream {
		t.Fatalf("expected allow+stream, got %+v", dec)
	}
	// Under per_run_output_review=ask_only, an unmatched Stream=true request must be denied fail-closed.
	dec2 := Evaluate(p, EvalInput{Executable: "make", Args: []string{"test"}, Stream: true}, nil)
	if dec2.Action != ActionDeny {
		t.Fatalf("expected deny when streaming conflicts with ask_only output review, got %+v", dec2)
	}

	// Streaming allow rule without allow_stdin=true must not auto-allow unreviewed streamed stdin.
	noStdin := []byte(`{
		"version": 1,
		"default_action": "ask",
		"rules": [{
			"id": "allow-pytest-stream-no-stdin",
			"action": "allow",
			"stream": true,
			"executables": ["pytest"],
			"args": {"allow_any_args": true}
		}]
	}`)
	pNoStdin, _, err := Parse(noStdin)
	if err != nil {
		t.Fatalf("Parse(noStdin) failed: %v", err)
	}
	decNoStdin := Evaluate(pNoStdin, EvalInput{Executable: "pytest", Args: []string{"-q"}, Stream: true}, nil)
	if decNoStdin.Action != ActionAsk || decNoStdin.Stream {
		t.Fatalf("expected ask without stream when allow_stdin=false, got %+v", decNoStdin)
	}

	// Unified policy.json loads commands section cleanly.
	unified := []byte(`{
		"version": 1,
		"commands": {
			"version": 1,
			"default_action": "deny"
		},
		"proxy": {
			"version": 1,
			"default_action": "ask"
		}
	}`)
	up, _, err := ParseOrUnified(unified)
	if err != nil || up.DefaultAction != ActionDeny {
		t.Fatalf("ParseOrUnified failed: p=%+v err=%v", up, err)
	}
}
