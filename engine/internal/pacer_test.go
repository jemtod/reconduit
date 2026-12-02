package internal

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPacerSpacesStartsAndHonorsCancellation(t *testing.T) {
	pacer := NewPacer(20)
	started := time.Now()
	for range 3 {
		if err := pacer.Wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if elapsed := time.Since(started); elapsed < 80*time.Millisecond {
		t.Fatalf("three operations were not paced: %s", elapsed)
	}

	pacer = NewPacer(2)
	if err := pacer.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := pacer.Wait(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("pacer cancellation error = %v", err)
	}
}
