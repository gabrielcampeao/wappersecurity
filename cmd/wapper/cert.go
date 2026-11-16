package main

import (
	"bytes"
	"crypto/x509"
	"time"
)

const maxCertNames = 20

// Certificate holds the few fields of a TLS certificate that the report shows.
type Certificate struct {
	Subject    string   `json:"subject"`
	Issuer     string   `json:"issuer"`
	Expires    string   `json:"expires"` // ISO date, UTC
	Names      []string `json:"names"`   // DNS names and IP addresses the certificate covers
	SelfSigned bool     `json:"self_signed"`
}

func (c *Certificate) daysLeft(now time.Time) int {
	expires, err := time.Parse("2006-01-02", c.Expires)
	if err != nil {
		return 0
	}
	hours := expires.Sub(now).Hours()
	days := int(hours / 24)
	if hours < 0 && float64(days)*24 != hours {
		days-- // round down, so a certificate that expired an hour ago has -1 days left
	}
	return days
}

func firstName(common string, organization []string) string {
	if common != "" {
		return safe(common, 100)
	}
	if len(organization) > 0 {
		return safe(organization[0], 100)
	}
	return ""
}

// describeCertificate reads a certificate the scanner has no reason to trust.
func describeCertificate(cert *x509.Certificate) *Certificate {
	names := []string{}
	for _, name := range cert.DNSNames {
		if name = safe(name, 100); name != "" {
			names = append(names, name)
		}
	}
	for _, address := range cert.IPAddresses {
		names = append(names, address.String())
	}
	if len(names) > maxCertNames {
		names = names[:maxCertNames]
	}
	return &Certificate{
		Subject:    firstName(cert.Subject.CommonName, cert.Subject.Organization),
		Issuer:     firstName(cert.Issuer.CommonName, cert.Issuer.Organization),
		Expires:    cert.NotAfter.UTC().Format("2006-01-02"),
		Names:      names,
		SelfSigned: bytes.Equal(cert.RawIssuer, cert.RawSubject),
	}
}
