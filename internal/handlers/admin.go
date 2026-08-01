package handlers

import (
	"fmt"
	"net/url"
	"openauth/internal/discordbot"
	"openauth/internal/models"
	"openauth/internal/repository"
	"openauth/internal/security"
	"openauth/internal/webhooks"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
)



type CreateBulkLicensesRequest struct {
	AppID          string             `json:"app_id"`
	Prefix         string             `json:"prefix"`
	Count          int                `json:"count"`
	Type           models.LicenseType `json:"type"`
	DurationDays   int                `json:"duration_days"`
	DurationHours  int                `json:"duration_hours"`
	MaxHWIDResets  int                `json:"max_hwid_resets"`
	MaxSessions    int                `json:"max_sessions"`
	Note           string             `json:"note"`
}



type RevokeLicenseRequest struct {
	LicenseKey string `json:"license_key"`
}

type ResetHWIDRequest struct {
	LicenseKey string `json:"license_key"`
}

// HandleGetStats returns platform metrics
func HandleGetStats(c *fiber.Ctx) error {
	var totalLicenses, activeLicenses, revokedLicenses, totalLogs, totalApps int64

	repository.DB.Model(&models.App{}).Count(&totalApps)
	repository.DB.Model(&models.License{}).Count(&totalLicenses)
	repository.DB.Model(&models.License{}).Where("is_used = ? AND is_revoked = ?", true, false).Count(&activeLicenses)
	repository.DB.Model(&models.License{}).Where("is_revoked = ?", true).Count(&revokedLicenses)
	repository.DB.Model(&models.AuditLog{}).Count(&totalLogs)

	return c.JSON(models.APIResponse{
		Success: true,
		Data: fiber.Map{
			"total_apps":       totalApps,
			"total_licenses":   totalLicenses,
			"active_licenses":  activeLicenses,
			"revoked_licenses": revokedLicenses,
			"total_logs":       totalLogs,
		},
	})
}

// HandleGetLicenses returns list of license keys
func HandleGetLicenses(c *fiber.Ctx) error {
	appID := c.Query("app_id")
	var licenses []models.License

	query := repository.DB.Order("created_at desc")
	if appID != "" {
		query = query.Where("app_id = ?", appID)
	}

	query.Find(&licenses)

	return c.JSON(models.APIResponse{
		Success: true,
		Data:    licenses,
	})
}

// HandleCreateBulkLicenses generates N license keys bound to an App
func HandleCreateBulkLicenses(c *fiber.Ctx) error {
	var req CreateBulkLicensesRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_INPUT",
				Message: "Invalid request payload",
			},
		})
	}

	if req.Count <= 0 {
		req.Count = 1
	}
	if req.Count > 100 {
		req.Count = 100
	}
	if req.DurationDays <= 0 {
		req.DurationDays = 30
	}
	if req.MaxHWIDResets <= 0 {
		req.MaxHWIDResets = 3
	}
	if req.Type == "" {
		req.Type = models.LicenseLifetime
	}

	// Default to first app if app_id is empty
	if req.AppID == "" {
		var firstApp models.App
		if err := repository.DB.First(&firstApp).Error; err == nil {
			req.AppID = firstApp.ID
		}
	}

	var generated []models.License
	for i := 0; i < req.Count; i++ {
		keyStr, err := security.GenerateLicenseKeyWithPrefix(req.Prefix)
		if err != nil {
			continue
		}

		lic := models.License{
			AppID:         req.AppID,
			Key:           keyStr,
			Type:          req.Type,
			DurationDays:  req.DurationDays,
			DurationHours: req.DurationHours,
			MaxHWIDResets: req.MaxHWIDResets,
			MaxSessions:   1,
			Note:          req.Note,
		}


		if err := repository.DB.Create(&lic).Error; err == nil {
			generated = append(generated, lic)
		}
	}

	repository.DB.Create(&models.AuditLog{
		AppID:     req.AppID,
		IPAddress: c.IP(),
		Action:    "BULK_KEYS_GENERATED",
		Details:   fmt.Sprintf("Generated %d keys (Prefix: %s) for app ID: %s", len(generated), req.Prefix, req.AppID),
		Status:    "SUCCESS",
	})

	webhooks.SendEvent(
		"BULK_KEYS_GENERATED",
		"🔑 Bulk License Keys Generated",
		fmt.Sprintf("Generated %d new license keys for app ID: `%s`", len(generated), req.AppID),
		map[string]string{
			"Count":    fmt.Sprintf("%d", len(generated)),
			"Type":     string(req.Type),
			"Prefix":   req.Prefix,
			"Duration": fmt.Sprintf("%d days", req.DurationDays),
		},
	)

	return c.Status(fiber.StatusCreated).JSON(models.APIResponse{
		Success: true,
		Data:    generated,
	})
}


// HandleRevokeLicense bans or unbans a license key
func HandleRevokeLicense(c *fiber.Ctx) error {
	var req RevokeLicenseRequest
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
				Code:    "NOT_FOUND",
				Message: "License key not found",
			},
		})
	}

	// Toggle revocation
	lic.IsRevoked = !lic.IsRevoked
	repository.DB.Save(&lic)

	action := "LICENSE_BAN"
	if !lic.IsRevoked {
		action = "LICENSE_UNBAN"
	}

	repository.DB.Create(&models.AuditLog{
		AppID:      lic.AppID,
		LicenseKey: lic.Key,
		IPAddress:  c.IP(),
		Action:     action,
		Details:    "License key revocation toggled",
		Status:     "SUCCESS",
	})

	return c.JSON(models.APIResponse{
		Success: true,
		Data:    lic,
	})
}

// HandleAdminResetHWID resets HWID for a license key
func HandleAdminResetHWID(c *fiber.Ctx) error {
	var req ResetHWIDRequest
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
				Code:    "NOT_FOUND",
				Message: "License key not found",
			},
		})
	}

	lic.HWIDHash = ""
	repository.DB.Save(&lic)

	repository.DB.Create(&models.AuditLog{
		AppID:      lic.AppID,
		LicenseKey: lic.Key,
		IPAddress:  c.IP(),
		Action:     "ADMIN_HWID_RESET",
		Details:    "Admin reset HWID binding",
		Status:     "SUCCESS",
	})

	return c.JSON(models.APIResponse{
		Success: true,
		Data:    lic,
	})
}

type EditLicenseExpiryRequest struct {
	LicenseKey    string             `json:"license_key"`
	Type          models.LicenseType `json:"type"`
	DurationDays  int                `json:"duration_days"`
	DurationHours int                `json:"duration_hours"`
	Action        string             `json:"action"`
	CustomExpiry  string             `json:"custom_expiry"`
}

// HandleEditLicenseExpiry modifies or extends expiration date of a license key
func HandleEditLicenseExpiry(c *fiber.Ctx) error {
	var req EditLicenseExpiryRequest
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
				Code:    "NOT_FOUND",
				Message: "License key not found",
			},
		})
	}

	if req.Type != "" {
		lic.Type = req.Type
	}

	if lic.Type == models.LicenseLifetime {
		lic.ExpiresAt = nil
		lic.DurationDays = 0
		lic.DurationHours = 0
	} else {
		// Subscription license
		if req.CustomExpiry != "" {
			t, err := time.Parse(time.RFC3339, req.CustomExpiry)
			if err != nil {
				t, err = time.Parse("2006-01-02T15:04", req.CustomExpiry)
			}
			if err == nil {
				lic.ExpiresAt = &t
			}
		} else {
			var base time.Time
			if req.Action == "ADD" && lic.ExpiresAt != nil && lic.ExpiresAt.After(time.Now()) {
				base = *lic.ExpiresAt
			} else {
				base = time.Now()
			}

			days := req.DurationDays
			hours := req.DurationHours
			if days == 0 && hours == 0 && req.Action != "ADD" {
				days = 30
			}

			newExp := base.AddDate(0, 0, days).Add(time.Duration(hours) * time.Hour)
			lic.ExpiresAt = &newExp
			if days > 0 {
				lic.DurationDays = days
			}
			if hours > 0 {
				lic.DurationHours = hours
			}
		}
	}

	if err := repository.DB.Save(&lic).Error; err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "SAVE_ERROR",
				Message: "Failed to update license expiration",
			},
		})
	}

	repository.DB.Create(&models.AuditLog{
		AppID:      lic.AppID,
		LicenseKey: lic.Key,
		IPAddress:  c.IP(),
		Action:     "ADMIN_EDIT_EXPIRY",
		Details:    fmt.Sprintf("Admin updated license expiry (Type: %s, ExpiresAt: %v)", lic.Type, lic.ExpiresAt),
		Status:     "SUCCESS",
	})

	return c.JSON(models.APIResponse{
		Success: true,
		Data:    lic,
	})
}

// HandleGetAuditLogs returns audit log entries
func HandleGetAuditLogs(c *fiber.Ctx) error {
	var logs []models.AuditLog
	repository.DB.Order("created_at desc").Limit(200).Find(&logs)

	return c.JSON(models.APIResponse{
		Success: true,
		Data:    logs,
	})
}

type DeleteLicenseRequest struct {
	LicenseKey string `json:"license_key"`
}

type BulkDeleteLicensesRequest struct {
	LicenseKeys []string `json:"license_keys"`
}

// HandleDeleteLicense permanently deletes a license key
func HandleDeleteLicense(c *fiber.Ctx) error {
	rawKey := c.Params("key")
	licenseKey, _ := url.QueryUnescape(rawKey)
	if licenseKey == "" {
		licenseKey = c.Query("license_key")
	}
	if licenseKey == "" {
		licenseKey = c.Query("key")
	}
	if licenseKey == "" {
		var req struct {
			LicenseKey string `json:"license_key"`
			Key        string `json:"key"`
		}
		if err := c.BodyParser(&req); err == nil {
			if req.LicenseKey != "" {
				licenseKey = req.LicenseKey
			} else if req.Key != "" {
				licenseKey = req.Key
			}
		}
	}
	licenseKey = strings.TrimSpace(licenseKey)

	if licenseKey == "" {
		return c.Status(fiber.StatusBadRequest).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_INPUT",
				Message: "license_key is required",
			},
		})
	}

	var lic models.License
	if err := repository.DB.Where("key = ? OR id = ?", licenseKey, licenseKey).First(&lic).Error; err != nil {
		return c.Status(fiber.StatusNotFound).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "NOT_FOUND",
				Message: "License key not found",
			},
		})
	}


	// Delete license (Unscoped to hard delete or gorm soft delete)
	if err := repository.DB.Unscoped().Delete(&lic).Error; err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "DELETE_ERROR",
				Message: "Failed to delete license key",
			},
		})
	}

	// Log audit event
	repository.DB.Create(&models.AuditLog{
		AppID:      lic.AppID,
		LicenseKey: lic.Key,
		IPAddress:  c.IP(),
		Action:     "LICENSE_DELETED",
		Details:    "License key deleted by admin",
		Status:     "SUCCESS",
	})

	return c.JSON(models.APIResponse{
		Success: true,
		Data: fiber.Map{
			"message": "License key deleted successfully",
			"key":     lic.Key,
		},
	})
}

// HandleBulkDeleteLicenses deletes multiple license keys at once
func HandleBulkDeleteLicenses(c *fiber.Ctx) error {
	var req BulkDeleteLicensesRequest
	if err := c.BodyParser(&req); err != nil || len(req.LicenseKeys) == 0 {
		return c.Status(fiber.StatusBadRequest).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_INPUT",
				Message: "license_keys array is required",
			},
		})
	}

	if err := repository.DB.Unscoped().Where("key IN ?", req.LicenseKeys).Delete(&models.License{}).Error; err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "DELETE_ERROR",
				Message: "Failed to bulk delete licenses",
			},
		})
	}

	repository.DB.Create(&models.AuditLog{
		IPAddress: c.IP(),
		Action:    "BULK_LICENSES_DELETED",
		Details:   "Deleted multiple license keys",
		Status:    "SUCCESS",
	})

	return c.JSON(models.APIResponse{
		Success: true,
		Data: fiber.Map{
			"message": "Selected license keys deleted successfully",
			"count":   len(req.LicenseKeys),
		},
	})
}

// HandleClearAuditLogs clears all audit logs from database
func HandleClearAuditLogs(c *fiber.Ctx) error {
	if err := repository.DB.Unscoped().Where("1 = 1").Delete(&models.AuditLog{}).Error; err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "DELETE_ERROR",
				Message: "Failed to clear audit logs",
			},
		})
	}

	repository.DB.Create(&models.AuditLog{
		IPAddress: c.IP(),
		Action:    "LOGS_CLEARED",
		Details:   "Security audit logs cleared by admin",
		Status:    "SUCCESS",
	})

	return c.JSON(models.APIResponse{
		Success: true,
		Data: fiber.Map{
			"message": "Audit logs cleared successfully",
		},
	})
}

type WebhookConfigRequest struct {
	AllInOneWebhookURL   string `json:"all_in_one_webhook_url"`
	WebhookKeyRedeemed   string `json:"webhook_key_redeemed"`
	WebhookBulkGenerated string `json:"webhook_bulk_generated"`
	WebhookHWIDMismatch  string `json:"webhook_hwid_mismatch"`
	WebhookKeyExpired    string `json:"webhook_key_expired"`
	WebhookURL           string `json:"webhook_url,omitempty"`
}

// HandleGetWebhookConfig returns currently configured webhook URLs
func HandleGetWebhookConfig(c *fiber.Ctx) error {
	cfg := webhooks.GetConfig()
	return c.JSON(models.APIResponse{
		Success: true,
		Data: fiber.Map{
			"config":                 cfg,
			"webhook_url":            cfg.AllInOneWebhookURL,
			"all_in_one_webhook_url": cfg.AllInOneWebhookURL,
			"webhook_key_redeemed":   cfg.WebhookKeyRedeemed,
			"webhook_bulk_generated": cfg.WebhookBulkGenerated,
			"webhook_hwid_mismatch":  cfg.WebhookHWIDMismatch,
			"webhook_key_expired":    cfg.WebhookKeyExpired,
		},
	})
}

// HandleSaveWebhookConfig updates webhook notification URLs
func HandleSaveWebhookConfig(c *fiber.Ctx) error {
	var req WebhookConfigRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_INPUT",
				Message: "Invalid webhook payload",
			},
		})
	}

	if req.AllInOneWebhookURL == "" && req.WebhookURL != "" {
		req.AllInOneWebhookURL = req.WebhookURL
	}

	cfg := webhooks.WebhookConfig{
		AllInOneWebhookURL:   req.AllInOneWebhookURL,
		WebhookKeyRedeemed:   req.WebhookKeyRedeemed,
		WebhookBulkGenerated: req.WebhookBulkGenerated,
		WebhookHWIDMismatch:  req.WebhookHWIDMismatch,
		WebhookKeyExpired:    req.WebhookKeyExpired,
	}

	webhooks.SetConfig(cfg)

	webhooks.SendEvent(
		"WEBHOOK_CONFIGURED",
		"🔔 Webhook Configured Successfully",
		"OpenAuth security alerts will now be dispatched according to your webhook routing rules.",
		map[string]string{
			"All_In_One": req.AllInOneWebhookURL,
			"IP":         c.IP(),
		},
	)

	return c.JSON(models.APIResponse{
		Success: true,
		Data: fiber.Map{
			"message": "Webhook routing configuration saved successfully",
			"config":  cfg,
		},
	})
}


// HandleCleanupExpiredKeys scans DB for expired subscription licenses and revokes them
func HandleCleanupExpiredKeys(c *fiber.Ctx) error {
	now := time.Now()
	var expiredLicenses []models.License

	// Query subscription licenses whose expires_at is before now and not yet revoked
	repository.DB.Where("type = ? AND expires_at IS NOT NULL AND expires_at < ? AND is_revoked = ?", models.LicenseSubscription, now, false).Find(&expiredLicenses)

	count := len(expiredLicenses)
	if count > 0 {
		for i := range expiredLicenses {
			expiredLicenses[i].IsRevoked = true
			repository.DB.Save(&expiredLicenses[i])

			repository.DB.Create(&models.AuditLog{
				AppID:      expiredLicenses[i].AppID,
				LicenseKey: expiredLicenses[i].Key,
				IPAddress:  "SYSTEM",
				Action:     "KEY_EXPIRED",
				Details:    "License subscription automatically expired",
				Status:     "SUCCESS",
			})
		}

		webhooks.SendEvent(
			"EXPIRED_CLEANUP",
			"⌛ License Key Expiry Cleanup Completed",
			fmt.Sprintf("Automatically revoked %d expired subscription license keys.", count),
			map[string]string{
				"Expired_Count": fmt.Sprintf("%d", count),
				"Processed_At":  now.Format(time.RFC3339),
			},
		)
	}

	return c.JSON(models.APIResponse{
		Success: true,
		Data: fiber.Map{
			"message":       fmt.Sprintf("Scan completed. Revoked %d expired subscription keys.", count),
			"expired_count": count,
		},
	})
}

type DiscordBotConfigRequest struct {
	BotToken string `json:"bot_token"`
	ClientID string `json:"client_id"`
}

// HandleGetDiscordBotConfig returns Discord Bot configuration and invite link
func HandleGetDiscordBotConfig(c *fiber.Ctx) error {
	return c.JSON(models.APIResponse{
		Success: true,
		Data: fiber.Map{
			"bot_token":   discordbot.GetBotToken(),
			"client_id":   discordbot.GetClientID(),
			"invite_link": discordbot.GenerateInviteLink(),
		},
	})
}

// HandleSaveDiscordBotConfig updates Discord Bot Token and Client ID
func HandleSaveDiscordBotConfig(c *fiber.Ctx) error {
	var req DiscordBotConfigRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_INPUT",
				Message: "Invalid request payload",
			},
		})
	}

	discordbot.SetBotConfig(req.BotToken, req.ClientID)

	return c.JSON(models.APIResponse{
		Success: true,
		Data: fiber.Map{
			"message":     "Discord Bot configuration updated successfully",
			"bot_token":   req.BotToken,
			"client_id":   req.ClientID,
			"invite_link": discordbot.GenerateInviteLink(),
		},
	})
}

type CreateAdminUserRequest struct {
	AppID         string             `json:"app_id"`
	Username      string             `json:"username"`
	Password      string             `json:"password"`
	LicenseKey    string             `json:"license_key"`
	Type          models.LicenseType `json:"type"`
	DurationDays  int                `json:"duration_days"`
	DurationHours int                `json:"duration_hours"`
	MaxHWIDResets int                `json:"max_hwid_resets"`
	Note          string             `json:"note"`
}

type DeleteAdminUserRequest struct {
	LicenseKey string `json:"license_key"`
	Username   string `json:"username"`
}

// HandleGetUsers returns all licenses bound to usernames (app users)
func HandleGetUsers(c *fiber.Ctx) error {
	appID := c.Query("app_id")
	var licenses []models.License

	query := repository.DB.Where("bound_username != ''").Order("updated_at desc")
	if appID != "" {
		query = query.Where("app_id = ?", appID)
	}

	query.Find(&licenses)

	return c.JSON(models.APIResponse{
		Success: true,
		Data:    licenses,
	})
}

// HandleCreateUser creates a username/password account linked to an app
func HandleCreateUser(c *fiber.Ctx) error {
	var req CreateAdminUserRequest
	if err := c.BodyParser(&req); err != nil || req.Username == "" || req.Password == "" {
		return c.Status(fiber.StatusBadRequest).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_INPUT",
				Message: "username and password are required",
			},
		})
	}

	// Default to first app if app_id is empty
	if req.AppID == "" {
		var firstApp models.App
		if err := repository.DB.First(&firstApp).Error; err == nil {
			req.AppID = firstApp.ID
		}
	}

	if req.AppID == "" {
		return c.Status(fiber.StatusBadRequest).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "APP_NOT_FOUND",
				Message: "No application found. Please create an application first.",
			},
		})
	}

	// Verify App exists
	var appObj models.App
	if err := repository.DB.Where("id = ? OR name = ?", req.AppID, req.AppID).First(&appObj).Error; err != nil {
		return c.Status(fiber.StatusNotFound).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "APP_NOT_FOUND",
				Message: "Target application not found",
			},
		})
	}

	// Check if username already exists for this app
	var existingLic models.License
	if err := repository.DB.Where("bound_username = ? AND app_id = ?", req.Username, appObj.ID).First(&existingLic).Error; err == nil {
		return c.Status(fiber.StatusConflict).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "USER_EXISTS",
				Message: "Username is already registered for this application",
			},
		})
	}

	var lic models.License
	if req.LicenseKey != "" {
		// Use existing license key
		if err := repository.DB.Where("key = ?", req.LicenseKey).First(&lic).Error; err != nil {
			return c.Status(fiber.StatusNotFound).JSON(models.APIResponse{
				Success: false,
				Error: &models.APIError{
					Code:    "INVALID_LICENSE",
					Message: "Specified license key not found",
				},
			})
		}
		if lic.BoundUsername != "" {
			return c.Status(fiber.StatusConflict).JSON(models.APIResponse{
				Success: false,
				Error: &models.APIError{
					Code:    "LICENSE_ALREADY_USED",
					Message: "Specified license key is already bound to another user",
				},
			})
		}
	} else {
		// Auto-generate license key
		keyStr, err := security.GenerateLicenseKeyWithPrefix("USER")
		if err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(models.APIResponse{
				Success: false,
				Error: &models.APIError{
					Code:    "KEY_GEN_ERROR",
					Message: "Failed to generate license key for user",
				},
			})
		}

		licType := req.Type
		if licType == "" {
			licType = models.LicenseLifetime
		}

		maxResets := req.MaxHWIDResets
		if maxResets <= 0 {
			maxResets = 3
		}

		lic = models.License{
			Key:           keyStr,
			Type:          licType,
			DurationDays:  req.DurationDays,
			DurationHours: req.DurationHours,
			MaxHWIDResets: maxResets,
			MaxSessions:   1,
		}
	}

	passHash, err := security.HashPassword(req.Password)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "HASH_ERROR",
				Message: "Failed to hash user password",
			},
		})
	}

	lic.AppID = appObj.ID
	lic.BoundUsername = req.Username
	lic.BoundPasswordHash = passHash
	lic.IsUsed = true
	if req.Note != "" {
		lic.Note = req.Note
	}

	// Calculate Expiry Date for Subscription License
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

	if lic.ID != "" {
		repository.DB.Save(&lic)
	} else {
		if err := repository.DB.Create(&lic).Error; err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(models.APIResponse{
				Success: false,
				Error: &models.APIError{
					Code:    "CREATE_ERROR",
					Message: "Failed to save user account",
				},
			})
		}
	}

	repository.DB.Create(&models.AuditLog{
		AppID:      appObj.ID,
		LicenseKey: lic.Key,
		IPAddress:  c.IP(),
		Action:     "ADMIN_USER_CREATE",
		Details:    fmt.Sprintf("User account [%s] created by admin for app [%s]", req.Username, appObj.Name),
		Status:     "SUCCESS",
	})

	webhooks.SendEvent(
		"ADMIN_USER_CREATE",
		"👤 New App User Account Created",
		fmt.Sprintf("Admin created user account `%s` linked to app `%s` (Key: `%s`)", req.Username, appObj.Name, lic.Key),
		map[string]string{
			"Username": req.Username,
			"App":      appObj.Name,
			"License":  lic.Key,
		},
	)

	return c.Status(fiber.StatusCreated).JSON(models.APIResponse{
		Success: true,
		Data: fiber.Map{
			"message":     "User account created successfully",
			"username":    req.Username,
			"app_name":    appObj.Name,
			"app_id":      appObj.ID,
			"license_key": lic.Key,
			"license_type": lic.Type,
			"created_at":  lic.CreatedAt,
		},
	})
}

// HandleDeleteUser deletes an app user account
func HandleDeleteUser(c *fiber.Ctx) error {
	var req DeleteAdminUserRequest
	if err := c.BodyParser(&req); err != nil {
		req.LicenseKey = c.Query("license_key")
		req.Username = c.Query("username")
	}

	if req.LicenseKey == "" && req.Username == "" {
		req.LicenseKey = c.Params("key")
	}

	if req.LicenseKey == "" && req.Username == "" {
		return c.Status(fiber.StatusBadRequest).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_INPUT",
				Message: "license_key or username is required",
			},
		})
	}

	var lic models.License
	query := repository.DB.Where("bound_username != ''")
	if req.LicenseKey != "" {
		query = query.Where("key = ? OR id = ?", req.LicenseKey, req.LicenseKey)
	} else {
		query = query.Where("bound_username = ?", req.Username)
	}

	if err := query.First(&lic).Error; err != nil {
		return c.Status(fiber.StatusNotFound).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "USER_NOT_FOUND",
				Message: "App user account not found",
			},
		})
	}

	username := lic.BoundUsername
	appID := lic.AppID

	if err := repository.DB.Unscoped().Delete(&lic).Error; err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "DELETE_ERROR",
				Message: "Failed to delete user account",
			},
		})
	}

	repository.DB.Create(&models.AuditLog{
		AppID:      appID,
		LicenseKey: lic.Key,
		IPAddress:  c.IP(),
		Action:     "ADMIN_USER_DELETE",
		Details:    fmt.Sprintf("App user [%s] deleted by admin", username),
		Status:     "SUCCESS",
	})

	return c.JSON(models.APIResponse{
		Success: true,
		Data: fiber.Map{
			"message":  "App user account deleted successfully",
			"username": username,
		},
	})
}




