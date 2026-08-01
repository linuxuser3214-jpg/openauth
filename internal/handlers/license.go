package handlers

import (
	"openauth/internal/models"
	"openauth/internal/repository"
	"openauth/internal/security"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
)


type ValidateLicenseRequest struct {
	LicenseKey string `json:"license_key"`
	HWID       string `json:"hwid"`
}

type HWIDResetRequest struct {
	LicenseKey string `json:"license_key"`
}

// HandleValidateLicense validates license key, checks HWID binding, expiry, and issues session token
func HandleValidateLicense(c *fiber.Ctx) error {
	var req ValidateLicenseRequest
	if err := c.BodyParser(&req); err != nil || req.LicenseKey == "" {
		return c.Status(fiber.StatusBadRequest).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_INPUT",
				Message: "license_key is required",
			},
		})
	}

	var lic models.License
	if err := repository.DB.Where("key = ?", req.LicenseKey).First(&lic).Error; err != nil {
		repository.DB.Create(&models.AuditLog{
			LicenseKey: req.LicenseKey,
			IPAddress:  c.IP(),
			Action:     "LICENSE_VALIDATE",
			Details:    "License key not found",
			Status:     "FAILED",
		})

		return c.Status(fiber.StatusNotFound).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_LICENSE",
				Message: "License key is invalid or does not exist",
			},
		})
	}

	if lic.IsRevoked {
		return c.Status(fiber.StatusForbidden).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "LICENSE_REVOKED",
				Message: "This license key has been revoked or banned",
			},
		})
	}

	// Check Expiration for Subscription keys
	if lic.Type == models.LicenseSubscription && lic.ExpiresAt != nil {
		if time.Now().After(*lic.ExpiresAt) {
			return c.Status(fiber.StatusForbidden).JSON(models.APIResponse{
				Success: false,
				Error: &models.APIError{
					Code:    "LICENSE_EXPIRED",
					Message: "License subscription has expired",
				},
			})
		}
	}

	// Compute SHA-256 Hash of HWID (Never store raw HWID)
	clientHWIDHash := security.HashHWID(req.HWID)

	// Bind HWID on first use if not bound
	if lic.HWIDHash == "" {
		if clientHWIDHash != "" {
			lic.HWIDHash = clientHWIDHash
			lic.IsUsed = true
			if lic.Type == models.LicenseSubscription && lic.ExpiresAt == nil {
				var exp time.Time
				if lic.DurationHours > 0 {
					exp = time.Now().Add(time.Duration(lic.DurationHours) * time.Hour)
				} else if lic.DurationDays > 0 {
					exp = time.Now().AddDate(0, 0, lic.DurationDays)
				} else {
					exp = time.Now().AddDate(0, 0, 30)
				}
				lic.ExpiresAt = &exp
			}

			repository.DB.Save(&lic)
		}
	} else {
		// Verify HWID match
		if clientHWIDHash != "" && lic.HWIDHash != clientHWIDHash {
			repository.DB.Create(&models.AuditLog{
				LicenseKey: lic.Key,
				IPAddress:  c.IP(),
				Action:     "HWID_MISMATCH",
				Details:    "License key used from unauthorized HWID",
				Status:     "BLOCKED",
			})

			return c.Status(fiber.StatusForbidden).JSON(models.APIResponse{
				Success: false,
				Error: &models.APIError{
					Code:    "HWID_MISMATCH",
					Message: "Hardware ID (HWID) mismatch. Please reset HWID bound to this key.",
				},
			})
		}
	}

	// Generate JWT Session Token
	sessionToken, err := security.GenerateJWT("license-user", lic.Key, "CLIENT", 24)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "SESSION_ERROR",
				Message: "Failed to generate session token",
			},
		})
	}

	// Save Session
	session := models.Session{
		LicenseID: lic.ID,
		Token:     sessionToken,
		IPAddress: c.IP(),
		HWIDHash:  clientHWIDHash,
		ExpiresAt: time.Now().Add(24 * time.Hour),
	}
	repository.DB.Create(&session)

	// Audit Log
	repository.DB.Create(&models.AuditLog{
		LicenseKey: lic.Key,
		IPAddress:  c.IP(),
		Action:     "LICENSE_VALIDATE",
		Details:    "License validated successfully",
		Status:     "SUCCESS",
	})

	return c.JSON(models.APIResponse{
		Success: true,
		Data: fiber.Map{
			"message":      "License key validated successfully",
			"session_token": sessionToken,
			"license": fiber.Map{
				"key":              lic.Key,
				"type":             lic.Type,
				"expires_at":       lic.ExpiresAt,
				"hwid_bound":       lic.HWIDHash != "",
				"resets_remaining": lic.MaxHWIDResets - lic.UsedHWIDResets,
			},
		},
	})
}

// HandleHWIDReset allows resetting HWID binding if limit not exceeded
func HandleHWIDReset(c *fiber.Ctx) error {
	var req HWIDResetRequest
	if err := c.BodyParser(&req); err != nil || req.LicenseKey == "" {
		return c.Status(fiber.StatusBadRequest).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_INPUT",
				Message: "license_key is required",
			},
		})
	}

	var lic models.License
	if err := repository.DB.Where("key = ?", req.LicenseKey).First(&lic).Error; err != nil {
		return c.Status(fiber.StatusNotFound).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_LICENSE",
				Message: "License key not found",
			},
		})
	}

	if lic.UsedHWIDResets >= lic.MaxHWIDResets {
		return c.Status(fiber.StatusForbidden).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "RESET_LIMIT_EXCEEDED",
				Message: "Maximum HWID reset quota exceeded for this license key",
			},
		})
	}

	lic.HWIDHash = ""
	lic.UsedHWIDResets++
	repository.DB.Save(&lic)

	repository.DB.Create(&models.AuditLog{
		LicenseKey: lic.Key,
		IPAddress:  c.IP(),
		Action:     "HWID_RESET",
		Details:    "HWID reset granted",
		Status:     "SUCCESS",
	})

	return c.JSON(models.APIResponse{
		Success: true,
		Data: fiber.Map{
			"message":          "HWID reset successfully. You may now bind to a new device.",
			"resets_remaining": lic.MaxHWIDResets - lic.UsedHWIDResets,
		},
	})
}

type VerifyChecksumRequest struct {
	AppSecret string `json:"app_secret"`
	Checksum  string `json:"checksum"`
}

// HandleVerifyChecksum checks client binary integrity hash against expected app checksum
func HandleVerifyChecksum(c *fiber.Ctx) error {
	var req VerifyChecksumRequest
	if err := c.BodyParser(&req); err != nil || req.AppSecret == "" || req.Checksum == "" {
		return c.Status(fiber.StatusBadRequest).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_INPUT",
				Message: "app_secret and checksum are required",
			},
		})
	}

	var appObj models.App
	if err := repository.DB.Where("secret_key = ?", req.AppSecret).First(&appObj).Error; err != nil {
		return c.Status(fiber.StatusNotFound).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "APP_NOT_FOUND",
				Message: "Invalid App Secret Key",
			},
		})
	}

	var checksumVar models.AppVariable
	err := repository.DB.Where("app_id = ? AND key = ?", appObj.ID, "APP_CHECKSUM").First(&checksumVar).Error
	if err != nil {
		return c.JSON(models.APIResponse{
			Success: true,
			Data: fiber.Map{
				"verified": true,
				"message":  "No binary checksum lock configured for this app",
			},
		})
	}

	if strings.ToLower(strings.TrimSpace(checksumVar.Value)) != strings.ToLower(strings.TrimSpace(req.Checksum)) {
		repository.DB.Create(&models.AuditLog{
			AppID:     appObj.ID,
			IPAddress: c.IP(),
			Action:    "CHECKSUM_MISMATCH",
			Details:   "Tampered binary detected! Checksum mismatch: " + req.Checksum,
			Status:    "BLOCKED",
		})
		return c.Status(fiber.StatusForbidden).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "BINARY_TAMPERED",
				Message: "Application binary integrity check failed! Binary has been modified or patched.",
			},
		})
	}

	return c.JSON(models.APIResponse{
		Success: true,
		Data: fiber.Map{
			"verified": true,
			"message":  "Binary integrity hash verified successfully",
		},
	})
}
