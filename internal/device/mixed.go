package device

import (
	"context"
	"errors"
	"net"
	"time"
)

const StageHeader = "X-Mp-Stage"

var errStageExhausted = errors.New("сервер не смог установить соединение по правилу")

// Only advance during connection establishment. Denials, stale rules, TLS
// errors and invalid replies must never authorize a local bypass.
func (c Client) openMixed(ctx context.Context, s Session, t Target, d Decision, target string, reports *localReports) (net.Conn, Decision, error) {
	step := t.DirectStep
	if !ValidLocalInterface(step.Interface) || step.Position < 1 || t.LocalInterface != "" || s.RulesRevision == "" {
		return nil, d, errors.New("некорректный порядок подключений")
	}
	if !s.AppIdentities {
		c.identity = nil
	}
	if step.Position > 1 {
		c.stage = "before:" + s.RulesRevision
		conn, used, err := c.OpenNetwork(ctx, s.Revision, target, d.App, d.Network)
		var op *net.OpError
		if err == nil || !(errors.Is(err, errStageExhausted) || errors.As(err, &op) && op.Op == "dial") {
			return conn, used, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, d, err
	}
	d.Rule, d.Exit, d.Target = t.Rule, "local", target
	local := c.DialLocal
	if local == nil {
		local = dialLocal
	}
	attempt := ctx
	if !t.DirectLast {
		// Reserve time for the proxy when the current network drops DNS or TCP.
		var cancel context.CancelFunc
		attempt, cancel = context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
	}
	conn, used, err := local(attempt, d, s.AllowPrivate && !t.AppOnly(), step.Interface)
	if reports != nil {
		conn = reports.track(c, used, conn, err)
	}
	if err == nil || t.DirectLast {
		return conn, used, err
	}
	if ctx.Err() != nil {
		return nil, used, ctx.Err()
	}
	c.stage = "after:" + s.RulesRevision
	return c.OpenNetwork(ctx, s.Revision, target, d.App, d.Network)
}
