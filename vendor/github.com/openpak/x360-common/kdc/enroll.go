package kdc

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"
)

// Console enrolment: a real Xbox 360 keeps its own RSA-1024 console key (the
// hypervisor never releases it). The OpenPak enrol title signs a fresh nonce and certificate
// with XeKeysConsolePrivateKeySign and writes the request below; the server
// checks that signature against the public key in the console's own
// certificate and issues an OpenPak certificate over the same bytes [0,0xA8):
// same console ID, part number, type and key. Only the CA signature changes,
// so the CA private key stays on the server and no identity is shared.
//
// Request (EnrolRequestLen bytes, big-endian):
//
//	0x000   4  "OPXE"        0x004  4  version 2
//	0x008  16  nonce         0x018 424 certificate from XeKeysConsolePrivateKeySign
//	0x1C0 128  console signature over SHA1(EnrolDomain || nonce || certificate)
const (
	EnrolRequestLen = 0x240
	EnrolDomain     = "OPENPAK-X360-ENROLL-2"
	enrolNonceOff   = 0x08
	enrolCertOff    = 0x18
	enrolSigOff     = enrolCertOff + CertLen
)

var enrolMagic = []byte("OPXE\x00\x00\x00\x02")

// The retail kernel's byte order for console moduli and signatures is not yet
// measured on hardware (Wharf, our only signer so far, is big-endian). Each
// candidate is a full RSA verification against the certified key, never an
// unverified fallback. ponytail: three fixed orders; pin to the one the first
// hardware enrolment reports, then drop the rest.
var byteOrders = []string{"be", "le", "qw"}

func reorder(b []byte, order string) []byte {
	out := append([]byte(nil), b...)
	switch order {
	case "le":
		for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
			out[i], out[j] = out[j], out[i]
		}
	case "qw": // XeCryptBnQw: least significant qword first, each qword big-endian
		for i, j := 0, len(out)-8; i < j; i, j = i+8, j-8 {
			for k := 0; k < 8; k++ {
				out[i+k], out[j+k] = out[j+k], out[i+k]
			}
		}
	}
	return out
}

// verifyConsoleSig checks a PKCS#1 v1.5 SHA1 (DigestInfo) console signature in
// each candidate byte order; it returns the order that verified.
func verifyConsoleSig(pub *rsa.PublicKey, digest, sig []byte) (string, error) {
	for _, order := range byteOrders {
		if rsa.VerifyPKCS1v15(pub, 0, digestInfoSHA1(digest), reorder(sig, order)) == nil {
			return order, nil
		}
	}
	return "", errors.New("console signature")
}

// Enrolment is a verified request and the OpenPak certificate issued for it.
type Enrolment struct {
	Cert         []byte
	Digits       string
	ModulusOrder string
	SigOrder     string
}

// EnrolDigest is the 20-byte hash the console signs.
func EnrolDigest(nonce, cert []byte) []byte {
	h := sha1.New()
	h.Write([]byte(EnrolDomain))
	h.Write(nonce)
	h.Write(cert)
	return h.Sum(nil)
}

// Enrol verifies a console's proof of key possession and issues its
// certificate. This helper does not validate the retail certificate chain;
// admission is the operator's link decision.
// approvedCertificateSHA256 must come from an independently reviewed certificate
// captured from the intended device, not calculated blindly from this request.
// This manual approval is not Microsoft certificate-chain validation or an
// authenticated network enrollment protocol. Replay control belongs to the
// operator; do not expose this helper as an unauthenticated issuance endpoint.
func Enrol(ca *rsa.PrivateKey, req []byte, approvedCertificateSHA256 [32]byte) (*Enrolment, error) {
	if len(req) != EnrolRequestLen || !bytes.Equal(req[:8], enrolMagic) {
		return nil, errors.New("enrol request header")
	}
	src := req[enrolCertOff:enrolSigOff]
	if sha256.Sum256(src) != approvedCertificateSHA256 {
		return nil, errors.New("certificate not approved by operator")
	}
	if src[0] != certHeader[0] || src[1] != certHeader[1] {
		return nil, errors.New("certificate header")
	}
	if bytes.Equal(req[enrolNonceOff:enrolCertOff], make([]byte, 16)) {
		return nil, errors.New("empty nonce")
	}
	e := binary.BigEndian.Uint32(src[certExpOff:])
	if e < 3 || e%2 == 0 || e > 1<<31-1 {
		return nil, errors.New("console key exponent")
	}
	digest := EnrolDigest(req[enrolNonceOff:enrolCertOff], src)
	sig := req[enrolSigOff:]
	for _, mod := range byteOrders {
		n := new(big.Int).SetBytes(reorder(src[certModOff:certModOff+certModLen], mod))
		if n.BitLen() != certModLen*8 {
			continue
		}
		pub := &rsa.PublicKey{N: n, E: int(e)}
		order, err := verifyConsoleSig(pub, digest, sig)
		if err != nil {
			continue
		}
		cert, err := IssueCert(ca, src[:certExpOff], pub)
		if err != nil {
			return nil, err
		}
		return &Enrolment{Cert: cert, Digits: ConsoleDigits(cert), ModulusOrder: mod, SigOrder: order}, nil
	}
	return nil, errors.New("console signature")
}

// IssueCert builds a 424-byte OpenPak certificate from the identity bytes
// [0,0x24) and the console public key, signed by ca (PSS SHA1, salt 10).
func IssueCert(ca *rsa.PrivateKey, identity []byte, pub *rsa.PublicKey) ([]byte, error) {
	if len(identity) != certExpOff || pub.N.BitLen() != certModLen*8 {
		return nil, errors.New("certificate identity")
	}
	cert := make([]byte, CertLen)
	copy(cert, identity)
	copy(cert, certHeader)
	binary.BigEndian.PutUint32(cert[certExpOff:], uint32(pub.E))
	pub.N.FillBytes(cert[certModOff : certModOff+certModLen])
	digest := sha1.Sum(cert[:certSigned])
	sig, err := rsa.SignPSS(rand.Reader, ca, crypto.SHA1, digest[:], &rsa.PSSOptions{SaltLength: caSaltLen, Hash: crypto.SHA1})
	if err != nil {
		return nil, err
	}
	copy(cert[certSigned:], sig)
	return cert, VerifyCA(&ca.PublicKey, cert)
}
