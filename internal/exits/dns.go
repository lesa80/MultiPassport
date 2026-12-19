package exits

import (
	"context"
	"errors"
	"net"
	"time"
)

type dnsRetryKey struct{}
type dnsRetry struct {
	index    int
	samePath func(context.Context) bool
}
type resolverTimeout struct{ cause error }

func (e *resolverTimeout) Error() string { return e.cause.Error() }
func (e *resolverTimeout) Unwrap() error { return e.cause }

func timedOut(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout()
}

// A late DNS reply must never be obtained from a replacement tunnel
// that happens to have the same name. Keep the original dial deadline.
func retryLookup(ctx context.Context, sameResolver func(int) bool, lookup func() ([]net.IP, error)) ([]net.IP, error) {
	ips, err := lookup()
	if !timedOut(err) {
		return ips, err
	}
	retry, ok := ctx.Value(dnsRetryKey{}).(dnsRetry)
	deadline, limited := ctx.Deadline()
	if ok && limited && time.Until(deadline) > time.Second && ctx.Err() == nil && retry.samePath(ctx) && sameResolver(retry.index) && ctx.Err() == nil {
		ips, err = lookup()
	}
	if timedOut(err) {
		err = &resolverTimeout{err}
	}
	return ips, err
}

// Retry only DNS, never application datagrams. Keep listening for the first
// answer while a second transport tries the same resolver on the same link.
func lookupDNS(ctx context.Context, dialer *net.Dialer, endpoint, host, family string) ([]net.IP, error) {
	query, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return raceDNS(query, 450*time.Millisecond, func(tcp bool) ([]net.IP, error) {
		resolver := net.Resolver{PreferGo: true, Dial: func(_ context.Context, network, _ string) (net.Conn, error) {
			// Go selects DNS framing from the returned connection type.
			// Leave its normal UDP-to-TCP handling for truncated replies intact.
			if tcp {
				network = "tcp"
			}
			conn, err := dialer.DialContext(query, network+"4", endpoint)
			if err == nil {
				// LookupIP may leave a read running after the caller returns.
				context.AfterFunc(query, func() { conn.Close() })
			}
			return conn, err
		}}
		return resolver.LookupIP(query, family, host)
	})
}

func raceDNS(ctx context.Context, delay time.Duration, lookup func(bool) ([]net.IP, error)) ([]net.IP, error) {
	type result struct {
		addresses []net.IP
		err       error
	}
	// UDP immediately, TCP after one delay and one last UDP after two.
	const attempts = 3
	answers := make(chan result, attempts)
	var last error
	pending := 0
attempt:
	for i := 0; i < attempts; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pending++
		go func() {
			ips, err := lookup(i == 1)
			answers <- result{ips, err}
		}()
		var retry <-chan time.Time
		if i+1 < attempts {
			retry = time.After(delay)
		}
		for pending > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case answer := <-answers:
				pending--
				var dnsErr *net.DNSError
				if answer.err == nil || errors.As(answer.err, &dnsErr) && dnsErr.IsNotFound {
					return answer.addresses, answer.err
				}
				last = answer.err
			case <-retry:
				continue attempt
			}
		}
	}
	return nil, last
}

// FamilyProbe belongs to one sequential route attempt. Reuse only the DNS
// servers that actually returned a negative A answer for this connection.
// Never probe a different exit or interpret a timeout as absence of IPv4.
type FamilyProbe struct {
	negative []resolverPath
	other    bool
}
type resolverPath struct{ dev, server string }
type familyProbeKey struct{}

func (p *FamilyProbe) Context(ctx context.Context) context.Context {
	return context.WithValue(ctx, familyProbeKey{}, p)
}
func (p *FamilyProbe) observe(dev, server string, err error) {
	var dns *net.DNSError
	if !errors.As(err, &dns) || !dns.IsNotFound || dns.IsTimeout || dns.IsTemporary {
		p.other = true
		return
	}
	p.negative = append(p.negative, resolverPath{dev, server})
}

// Confirm only after the entire queue has failed, never on the fast path.
// Some VPN resolvers suppress AAAA. One positive AAAA answer suffices if
// every attempted resolution returned a definite negative A response.
func (p *FamilyProbe) IPv6Only(ctx context.Context, host string) bool {
	return p.confirm(ctx, func(ctx context.Context, path resolverPath) ([]net.IP, error) {
		dialer := boundDialer(path.dev)
		return lookupDNS(ctx, &dialer, net.JoinHostPort(path.server, "53"), host+".", "ip6")
	})
}
func (p *FamilyProbe) confirm(ctx context.Context, lookup func(context.Context, resolverPath) ([]net.IP, error)) bool {
	if p == nil || p.other || len(p.negative) == 0 || ctx.Err() != nil {
		return false
	}
	check, stop := context.WithTimeout(ctx, 800*time.Millisecond)
	defer stop()
	for _, path := range p.negative {
		if check.Err() != nil {
			return false
		}
		ips, err := lookup(check, path)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			if ip.To4() == nil && ip.IsGlobalUnicast() && checkIP(check, ip) == nil {
				return true
			}
		}
	}
	return false
}
