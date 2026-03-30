// Package RFC3645 implements a DNS provider for solving the DNS-01 challenge
// against Microsoft Active Directory / Windows DNS using RFC2136 updates
// authenticated with GSS-TSIG (Kerberos).
package rfc3645

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	adtsig "github.com/bodgit/tsig"
	"github.com/bodgit/tsig/gss"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/platform/config/env"
	"github.com/miekg/dns"
)

const ProviderName = "rfc3645"

// Environment variables.
const (
	envNamespace = "RFC3645_"

	EnvNameserver         = envNamespace + "NAMESERVER"  // dc01.example.com or dc01.example.com:53
	EnvZone               = envNamespace + "ZONE"        // explicit zone apex, e.g. home.unorthodoxdev.net.
	EnvRealm              = envNamespace + "REALM"       // EXAMPLE.COM (optional if host realm discovery works)
	EnvUsername           = envNamespace + "USERNAME"    // optional if using ambient creds
	EnvPassword           = envNamespace + "PASSWORD"    // avoid if possible; prefer keytab
	EnvKeytabPath         = envNamespace + "KEYTAB_FILE" // preferred
	EnvDNSTimeout         = envNamespace + "DNS_TIMEOUT"
	EnvTTL                = envNamespace + "TTL"
	EnvPropagationTimeout = envNamespace + "PROPAGATION_TIMEOUT"
	EnvPollingInterval    = envNamespace + "POLLING_INTERVAL"
	EnvSequenceInterval   = envNamespace + "SEQUENCE_INTERVAL"
)

var _ challenge.ProviderTimeout = (*DNSProvider)(nil)

type Config struct {
	Nameserver string
	Zone       string

	Realm      string
	Username   string
	Password   string
	KeytabPath string

	PropagationTimeout time.Duration
	PollingInterval    time.Duration
	TTL                int
	SequenceInterval   time.Duration
	DNSTimeout         time.Duration
}

func NewDefaultConfig() *Config {
	return &Config{
		TTL:                env.GetOrDefaultInt(EnvTTL, dns01.DefaultTTL),
		PropagationTimeout: env.GetOrDefaultSecond(EnvPropagationTimeout, dns01.DefaultPropagationTimeout),
		PollingInterval:    env.GetOrDefaultSecond(EnvPollingInterval, dns01.DefaultPollingInterval),
		SequenceInterval:   env.GetOrDefaultSecond(EnvSequenceInterval, dns01.DefaultPropagationTimeout),
		DNSTimeout:         env.GetOrDefaultSecond(EnvDNSTimeout, 10*time.Second),
	}
}

type DNSProvider struct {
	config *Config
}

func NewDNSProvider() (*DNSProvider, error) {
	values, err := env.Get(EnvNameserver)
	if err != nil {
		return nil, fmt.Errorf("RFC3645: %w", err)
	}

	cfg := NewDefaultConfig()
	cfg.Nameserver = values[EnvNameserver]
	cfg.Zone = env.GetOrDefaultString(EnvZone, "")
	cfg.Realm = env.GetOrDefaultString(EnvRealm, "")
	cfg.Username = env.GetOrDefaultString(EnvUsername, "")
	cfg.Password = env.GetOrDefaultString(EnvPassword, "")
	cfg.KeytabPath = env.GetOrDefaultString(EnvKeytabPath, "")

	return NewDNSProviderConfig(cfg)
}

func NewDNSProviderConfig(config *Config) (*DNSProvider, error) {
	if config == nil {
		return nil, errors.New("RFC3645: the configuration of the DNS provider is nil")
	}
	if config.Nameserver == "" {
		return nil, errors.New("RFC3645: nameserver missing")

	}

	// Append default port if omitted.
	if _, _, err := net.SplitHostPort(config.Nameserver); err != nil {
		if strings.Contains(err.Error(), "missing port") {
			config.Nameserver = net.JoinHostPort(config.Nameserver, "53")
		} else {
			return nil, fmt.Errorf("RFC3645: %w", err)
		}
	}

	if config.Zone != "" {
		config.Zone = dns.Fqdn(config.Zone)
	}

	// Enforce stronger auth hygiene:
	// - prefer keytab
	// - only fall back to password if explicitly configured
	if config.KeytabPath == "" && (config.Username == "" || config.Password == "") {
		return nil, errors.New("RFC3645: supply ADDNS_KEYTAB_FILE or ADDNS_USERNAME and ADDNS_PASSWORD")
	}

	return &DNSProvider{config: config}, nil
}

func (d *DNSProvider) Timeout() (timeout, interval time.Duration) {
	return d.config.PropagationTimeout, d.config.PollingInterval
}

func (d *DNSProvider) Sequential() time.Duration {
	return d.config.SequenceInterval
}

func (d *DNSProvider) Present(domain, token, keyAuth string) error {
	info := dns01.GetChallengeInfo(domain, keyAuth)

	if err := d.changeRecord("INSERT", info.EffectiveFQDN, info.Value, d.config.TTL); err != nil {
		return fmt.Errorf("RFC3645: failed to insert: %w", err)
	}

	return nil
}

func (d *DNSProvider) CleanUp(domain, token, keyAuth string) error {
	info := dns01.GetChallengeInfo(domain, keyAuth)

	if err := d.changeRecord("REMOVE", info.EffectiveFQDN, info.Value, d.config.TTL); err != nil {
		return fmt.Errorf("RFC3645: failed to remove: %w", err)
	}

	return nil
}

func (d *DNSProvider) changeRecord(action, fqdn, value string, ttl int) error {
	var zone string
	if d.config.Zone != "" {
		zone = d.config.Zone
	} else {
		var err error
		zone, err = dns01.FindZoneByFqdnCustom(fqdn, []string{d.config.Nameserver})
		if err != nil {
			return fmt.Errorf("find zone: %w", err)
		}
	}
	zone = dns.Fqdn(zone)

	rrs := []dns.RR{
		&dns.TXT{
			Hdr: dns.RR_Header{
				Name:   fqdn,
				Rrtype: dns.TypeTXT,
				Class:  dns.ClassINET,
				Ttl:    uint32(ttl),
			},
			Txt: []string{value},
		},
	}

	msg := new(dns.Msg).SetUpdate(zone)

	switch action {
	case "INSERT":
		// Defensive cleanup first, same behavior as lego RFC2136 provider.
		msg.RemoveRRset(rrs)
		msg.Insert(rrs)
	case "REMOVE":
		msg.Remove(rrs)
	default:
		return fmt.Errorf("unexpected action: %s", action)
	}

	// Windows secure dynamic updates are commonly done over TCP.
	dnsClient := &dns.Client{
		Net:     "tcp",
		Timeout: d.config.DNSTimeout,
	}

	gssClient, keyName, err := d.newGSSClient(dnsClient)
	if err != nil {
		return fmt.Errorf("create GSS-TSIG client: %w", err)
	}
	defer gssClient.Close()
	defer func() {
		_ = gssClient.DeleteContext(keyName)
	}()

	// Use the GSS provider directly, as in the library example.
	dnsClient.TsigProvider = gssClient

	msg.SetTsig(keyName, adtsig.GSS, 300, time.Now().Unix())

	reply, _, err := dnsClient.Exchange(msg, d.config.Nameserver)
	if err != nil {
		return fmt.Errorf("DNS update failed: %w", err)
	}

	if reply != nil && reply.Rcode != dns.RcodeSuccess {
		return fmt.Errorf("DNS update failed: server replied: %s", dns.RcodeToString[reply.Rcode])
	}

	return nil
}

func (d *DNSProvider) newGSSClient(dnsClient *dns.Client) (*gss.Client, string, error) {
	gssClient, err := gss.NewClient(dnsClient)
	if err != nil {
		return nil, "", err
	}

	server := d.config.Nameserver

	if d.config.KeytabPath != "" {
		keyName, _, err := gssClient.NegotiateContextWithKeytab(
			server,
			d.config.Realm,
			d.config.Username,
			d.config.KeytabPath,
		)
		if err != nil {
			_ = gssClient.Close()
			return nil, "", err
		}
		return gssClient, keyName, nil
	}

	keyName, _, err := gssClient.NegotiateContextWithCredentials(
		server,
		d.config.Realm,
		d.config.Username,
		d.config.Password,
	)
	if err != nil {
		_ = gssClient.Close()
		return nil, "", err
	}

	return gssClient, keyName, nil
}
