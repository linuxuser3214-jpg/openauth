package models

import (
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

type UserRole string

const (
	RoleAdmin UserRole = "ADMIN"
	RoleUser  UserRole = "USER"
)

type LicenseType string

const (
	LicenseLifetime     LicenseType = "LIFETIME"
	LicenseSubscription LicenseType = "SUBSCRIPTION"
)

// App represents an application created by a developer with a unique Secret Key
type App struct {
	ID        string         `gorm:"primaryKey;type:varchar(36)" json:"id"`
	Name      string         `gorm:"not null" json:"name"`
	SecretKey string         `gorm:"uniqueIndex;not null" json:"secret_key"`
	OwnerID   string         `gorm:"index;type:varchar(36)" json:"owner_id"`
	Status    string         `gorm:"default:'ACTIVE'" json:"status"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"-"`
}

func (a *App) BeforeCreate(tx *gorm.DB) error {
	if a.ID == "" {
		a.ID = uuid.New().String()
	}
	return nil
}

// User represents account holders
type User struct {
	ID           string         `gorm:"primaryKey;type:varchar(36)" json:"id"`
	Username     string         `gorm:"uniqueIndex;not null" json:"username"`
	Email        string         `gorm:"uniqueIndex;not null" json:"email"`
	PasswordHash string         `gorm:"not null" json:"-"`
	Role         UserRole       `gorm:"default:'USER'" json:"role"`
	IsBanned     bool           `gorm:"default:false" json:"is_banned"`
	CreatedAt    time.Time      `json:"created_at"`
	UpdatedAt    time.Time      `json:"updated_at"`
	DeletedAt    gorm.DeletedAt `gorm:"index" json:"-"`
}

func (u *User) BeforeCreate(tx *gorm.DB) error {
	if u.ID == "" {
		u.ID = uuid.New().String()
	}
	return nil
}

// License represents generated license keys bound to an App & User credentials
type License struct {
	ID                string         `gorm:"primaryKey;type:varchar(36)" json:"id"`
	AppID             string         `gorm:"index;type:varchar(36)" json:"app_id"`
	Key               string         `gorm:"uniqueIndex;not null" json:"key"`
	OwnerID           *string        `gorm:"index;type:varchar(36)" json:"owner_id,omitempty"`
	BoundUsername     string         `gorm:"index" json:"bound_username,omitempty"`
	BoundPasswordHash string         `json:"-"`
	Type              LicenseType    `gorm:"default:'LIFETIME'" json:"type"`
	DurationDays      int            `gorm:"default:30" json:"duration_days"`
	DurationHours     int            `gorm:"default:0" json:"duration_hours"`
	ExpiresAt         *time.Time     `json:"expires_at,omitempty"`

	HWIDHash          string         `gorm:"index;type:varchar(64)" json:"hwid_hash,omitempty"`
	MaxHWIDResets     int            `gorm:"default:3" json:"max_hwid_resets"`
	UsedHWIDResets    int            `gorm:"default:0" json:"used_hwid_resets"`
	MaxSessions       int            `gorm:"default:1" json:"max_sessions"`
	IsUsed            bool           `gorm:"default:false" json:"is_used"`
	IsRevoked         bool           `gorm:"default:false" json:"is_revoked"`
	Note              string         `json:"note"`
	CreatedAt         time.Time      `json:"created_at"`
	UpdatedAt         time.Time      `json:"updated_at"`
	DeletedAt         gorm.DeletedAt `gorm:"index" json:"-"`
}

func (l *License) BeforeCreate(tx *gorm.DB) error {
	if l.ID == "" {
		l.ID = uuid.New().String()
	}
	return nil
}

// Session represents active validated client sessions
type Session struct {
	ID        string    `gorm:"primaryKey;type:varchar(36)" json:"id"`
	AppID     string    `gorm:"index;type:varchar(36)" json:"app_id"`
	LicenseID string    `gorm:"index;not null;type:varchar(36)" json:"license_id"`
	Token     string    `gorm:"uniqueIndex;not null" json:"token"`
	IPAddress string    `json:"ip_address"`
	HWIDHash  string    `json:"hwid_hash"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
}

func (s *Session) BeforeCreate(tx *gorm.DB) error {
	if s.ID == "" {
		s.ID = uuid.New().String()
	}
	return nil
}

// AppVariable represents remote configuration variables stored per application
type AppVariable struct {
	ID        string    `gorm:"primaryKey;type:varchar(36)" json:"id"`
	AppID     string    `gorm:"index;type:varchar(36)" json:"app_id"`
	Key       string    `gorm:"not null" json:"key"`
	Value     string    `gorm:"type:text;not null" json:"value"`
	IsSecret  bool      `gorm:"default:false" json:"is_secret"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (v *AppVariable) BeforeCreate(tx *gorm.DB) error {
	if v.ID == "" {
		v.ID = uuid.New().String()
	}
	return nil
}

// AuditLog tracks security actions, validations, resets, and admin activities
type AuditLog struct {
	ID         string    `gorm:"primaryKey;type:varchar(36)" json:"id"`
	AppID      string    `json:"app_id,omitempty"`
	LicenseKey string    `gorm:"index" json:"license_key,omitempty"`
	IPAddress  string    `json:"ip_address"`
	Action     string    `gorm:"index;not null" json:"action"`
	Details    string    `gorm:"type:text" json:"details"`
	Status     string    `json:"status"` // SUCCESS, FAILED, BLOCKED
	CreatedAt  time.Time `json:"created_at"`
}

func (a *AuditLog) BeforeCreate(tx *gorm.DB) error {
	if a.ID == "" {
		a.ID = uuid.New().String()
	}
	return nil
}

// Standard API Response structure
type APIResponse struct {
	Success bool        `json:"success"`
	Data    interface{} `json:"data,omitempty"`
	Error   *APIError   `json:"error,omitempty"`
}

type APIError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}
