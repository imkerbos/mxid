package setting

import (
	"errors"
	"testing"
)

func TestValidateSecurityPolicy_RememberMeHoursBounds(t *testing.T) {
	s := &Service{}
	for _, tc := range []struct {
		hours int
		ok    bool
	}{
		{0, false}, {-1, false}, {1, true}, {168, true}, {MaxRememberMeHours, true}, {MaxRememberMeHours + 1, false},
	} {
		p := DefaultSecurityPolicy()
		p.Session.RememberMeHours = tc.hours
		err := s.ValidateSecurityPolicy(p)
		if tc.ok && err != nil {
			t.Errorf("hours=%d: unexpected error %v", tc.hours, err)
		}
		var rng ErrRememberMeHoursOutOfRange
		if !tc.ok && !errors.As(err, &rng) {
			t.Errorf("hours=%d: want ErrRememberMeHoursOutOfRange, got %v", tc.hours, err)
		}
	}
}

// The shipped default must pass its own validation, or every admin who opens
// the security page and saves without touching the field gets refused.
func TestValidateSecurityPolicy_DefaultPasses(t *testing.T) {
	if err := (&Service{}).ValidateSecurityPolicy(DefaultSecurityPolicy()); err != nil {
		t.Fatal(err)
	}
}
