package main

import (
	"testing"
	"time"
)

func TestO2Window(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	start := "2026-12-18T12:15:00+01:00"
	end := "2026-12-18T12:00:00Z"
	for _, tc := range []struct {
		since    time.Duration
		explicit bool
		from, to string
		want     time.Duration // zero for invalid combinations
	}{
		{time.Hour, false, "", "", time.Hour},
		{30 * time.Minute, true, "", "", 30 * time.Minute},
		{time.Hour, false, start, end, 45 * time.Minute},
		{time.Hour, true, start, end, 0},
		{time.Hour, false, "", end, 0},
		{time.Hour, false, start, "", 0},
		{time.Hour, false, "yesterday", end, 0},
		{time.Hour, false, end, start, 0},
		{-time.Minute, true, "", "", 0},
	} {
		got, err := o2Window(tc.since, tc.explicit, tc.from, tc.to, now)
		if tc.want == 0 {
			if err == nil {
				t.Errorf("accepted %+v", tc)
			}
		} else if err != nil || !got.To.Equal(now) || !got.From.Equal(now.Add(-tc.want)) {
			t.Errorf("%+v: got %+v, %v", tc, got, err)
		}
	}
}
