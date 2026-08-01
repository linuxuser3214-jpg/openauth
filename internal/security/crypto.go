package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

var jwtSecretKey = []byte("openauth_default_jwt_secret_key_change_in_production")

func SetJWTSecret(secret string) {
	if secret != "" {
		jwtSecretKey = []byte(secret)
	}
}

// HashPassword hashes a raw password using bcrypt (one-way irreversible hash)
func HashPassword(password string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(bytes), err
}

// CheckPasswordHash compares a raw password against a bcrypt hash
func CheckPasswordHash(password, hash string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	return err == nil
}

// HashHWID produces a SHA-256 one-way hash of client hardware ID
func HashHWID(rawHWID string) string {
	if rawHWID == "" {
		return ""
	}
	hash := sha256.Sum256([]byte(rawHWID))
	return hex.EncodeToString(hash[:])
}

// ComputeHMAC creates an anti-tamper HMAC-SHA256 signature using App Secret
func ComputeHMAC(data string, secret string) string {
	if secret == "" {
		secret = string(jwtSecretKey)
	}
	h := hmac.New(sha256.New, []byte(secret))
	h.Write([]byte(data))
	return hex.EncodeToString(h.Sum(nil))
}

// GenerateLicenseKey creates a 25-character alphanumeric key (XXXXX-XXXXX-XXXXX-XXXXX-XXXXX)
func GenerateLicenseKey() (string, error) {
	const charset = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // Excludes confusing chars (0, O, 1, I)
	b := make([]byte, 20)
	_, err := rand.Read(b)
	if err != nil {
		return "", err
	}

	for i := 0; i < 20; i++ {
		b[i] = charset[int(b[i])%len(charset)]
	}

	// Format as XXXXX-XXXXX-XXXXX-XXXXX
	formatted := string(b[0:5]) + "-" + string(b[5:10]) + "-" + string(b[10:15]) + "-" + string(b[15:20])
	return formatted, nil
}

// GenerateLicenseKeyWithPrefix creates a key with optional custom prefix (e.g. VIP-XXXXX-XXXXX-XXXXX)
func GenerateLicenseKeyWithPrefix(prefix string) (string, error) {
	key, err := GenerateLicenseKey()
	if err != nil {
		return "", err
	}
	if prefix != "" {
		return prefix + "-" + key, nil
	}
	return key, nil
}


type Claims struct {
	UserID     string `json:"user_id"`
	LicenseKey string `json:"license_key"`
	Role       string `json:"role"`
	jwt.RegisteredClaims
}

// GenerateJWT creates a signed session token
func GenerateJWT(userID, licenseKey, role string, durationHours int) (string, error) {
	expirationTime := time.Now().Add(time.Duration(durationHours) * time.Hour)
	claims := &Claims{
		UserID:     userID,
		LicenseKey: licenseKey,
		Role:       role,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expirationTime),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Issuer:    "OpenAuth-Engine",
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(jwtSecretKey)
}

// ValidateJWT verifies session token signature
func ValidateJWT(tokenStr string) (*Claims, error) {
	claims := &Claims{}
	token, err := jwt.ParseWithClaims(tokenStr, claims, func(token *jwt.Token) (interface{}, error) {
		return jwtSecretKey, nil
	})

	if err != nil || !token.Valid {
		return nil, errors.New("invalid or expired session token")
	}

	return claims, nil
}
