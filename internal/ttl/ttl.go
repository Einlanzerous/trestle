// Package ttl parses the lifetime syntax shared by uploads, `expire` and the
// per-token default: a Go duration, or a day count such as 30d.
package ttl

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Never asks for no expiry. It is how a caller opts out of a token's default.
const Never = "never"

// maxDays keeps days*24h inside a time.Duration.
const maxDays = 100_000

// Parse returns the positive duration s names.
func Parse(s string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil || n < 1 || n > maxDays {
			return 0, fmt.Errorf("ttl %q is not a positive day count", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("ttl %q is not a positive Go duration or Nd day count", s)
	}
	return d, nil
}
