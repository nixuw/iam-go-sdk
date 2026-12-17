package iamdir

import (
	"context"
	"time"
)

// SetClock replaces the clock of a Syncer in tests.
func (s *Syncer) SetClock(now func() time.Time) { s.now = now }

// SetSleep replaces the wait between the rounds of Run in tests.
func (s *Syncer) SetSleep(sleep func(context.Context, time.Duration) error) { s.sleep = sleep }

// SetSleep replaces the wait before a rate-limited request is repeated.
func (c *Client) SetSleep(sleep func(context.Context, time.Duration) error) { c.sleep = sleep }
