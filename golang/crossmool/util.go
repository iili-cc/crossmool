package crossmool

import (
	"encoding/base64"
	"encoding/hex"
	"regexp"
)

var hexRe = regexp.MustCompile(`^[0-9a-fA-F]+$`)

func IsHexString(s string) bool {
	return s != "" && hexRe.MatchString(s)
}

// IsBase64String reports whether s is a Base64 string. Unpadded Base64 is
// accepted as well (the cross-language contract allows it on input); generated
// output always uses padded standard Base64.
func IsBase64String(s string) bool {
	if s == "" {
		return false
	}
	if len(s)%4 == 0 {
		_, err := base64.StdEncoding.DecodeString(s)
		return err == nil
	}
	// A length that is not a multiple of 4 can only be unpadded Base64.
	_, err := base64.RawStdEncoding.DecodeString(s)
	return err == nil
}

// DecodeHexString decodes a Hex string. Odd-length input is rejected.
func DecodeHexString(s string) ([]byte, error) {
	return hex.DecodeString(s)
}

// EncodeHex returns lower-case Hex, matching every crossmool language.
func EncodeHex(data []byte) string {
	return hex.EncodeToString(data)
}

// DecodeBase64String decodes padded or unpadded standard Base64.
func DecodeBase64String(s string) ([]byte, error) {
	if len(s)%4 != 0 {
		return base64.RawStdEncoding.DecodeString(s)
	}
	return base64.StdEncoding.DecodeString(s)
}

func EncodeBase64(data []byte) string {
	return base64.StdEncoding.EncodeToString(data)
}

// convert string (hex or base64) to bytes
func ConvertStringToBytes(s string) ([]byte, error) {
	if IsHexString(s) {
		return DecodeHexString(s)
	}
	if IsBase64String(s) {
		return DecodeBase64String(s)
	}
	return nil, ErrUnsupportedEncoding
}

// defined errors
var (
	ErrUnsupportedEncoding = &ErrString{"unsupported encoding: expect hex or base64"}
)

type ErrString struct{ s string }

func (e *ErrString) Error() string { return e.s }

func NewErrString(s string) error { return &ErrString{s} }
