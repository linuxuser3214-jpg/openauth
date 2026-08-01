package handlers

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"openauth/internal/models"
	"openauth/internal/repository"
	"openauth/internal/security"
	"openauth/internal/webhooks"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
)



type CreateAppRequest struct {
	Name string `json:"name"`
}

type LicenseUserRegisterRequest struct {
	AppSecret  string `json:"app_secret"`
	LicenseKey string `json:"license_key"`
	Username   string `json:"username"`
	Password   string `json:"password"`
	HWID       string `json:"hwid"`
}

type LicenseUserLoginRequest struct {
	AppSecret string `json:"app_secret"`
	Username  string `json:"username"`
	Password  string `json:"password"`
	HWID      string `json:"hwid"`
}

// GenerateSecretKey creates a random 32-byte hex secret key
func GenerateSecretKey() string {
	bytes := make([]byte, 16)
	rand.Read(bytes)
	return "app_secret_" + hex.EncodeToString(bytes)
}

// HandleCreateApp creates a new developer app with secret key
func HandleCreateApp(c *fiber.Ctx) error {
	var req CreateAppRequest
	if err := c.BodyParser(&req); err != nil || req.Name == "" {
		return c.Status(fiber.StatusBadRequest).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_INPUT",
				Message: "App name is required",
			},
		})
	}

	userID := c.Locals("userID")
	ownerID := ""
	if userID != nil {
		ownerID = userID.(string)
	}

	appObj := models.App{
		Name:      req.Name,
		SecretKey: GenerateSecretKey(),
		OwnerID:   ownerID,
		Status:    "ACTIVE",
	}

	if err := repository.DB.Create(&appObj).Error; err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "CREATE_ERROR",
				Message: "Failed to create application",
			},
		})
	}

	return c.Status(fiber.StatusCreated).JSON(models.APIResponse{
		Success: true,
		Data:    appObj,
	})
}

// HandleGetApps returns all apps
func HandleGetApps(c *fiber.Ctx) error {
	var apps []models.App
	repository.DB.Order("created_at desc").Find(&apps)

	return c.JSON(models.APIResponse{
		Success: true,
		Data:    apps,
	})
}

// HandleLicenseUserRegister binds a license key to a username, password, and HWID upon first use
func HandleLicenseUserRegister(c *fiber.Ctx) error {
	var req LicenseUserRegisterRequest
	if err := c.BodyParser(&req); err != nil || req.LicenseKey == "" || req.Username == "" || req.Password == "" || req.AppSecret == "" {
		return c.Status(fiber.StatusBadRequest).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_INPUT",
				Message: "app_secret, license_key, username, password, and hwid are required",
			},
		})
	}

	// Verify App Secret
	var appObj models.App
	if err := repository.DB.Where("secret_key = ?", req.AppSecret).First(&appObj).Error; err != nil {
		return c.Status(fiber.StatusUnauthorized).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_APP_SECRET",
				Message: "Invalid application secret key",
			},
		})
	}

	// Find License
	var lic models.License
	if err := repository.DB.Where("key = ?", req.LicenseKey).First(&lic).Error; err != nil {
		return c.Status(fiber.StatusNotFound).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_LICENSE",
				Message: "License key does not exist",
			},
		})
	}

	// ENFORCE: License App ID must match the App Secret ID!
	if lic.AppID != "" && lic.AppID != appObj.ID {
		return c.Status(fiber.StatusForbidden).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "LICENSE_APP_MISMATCH",
				Message: "This license key belongs to a different application and cannot be used with this App Secret",
			},
		})
	}

	if lic.IsRevoked {
		return c.Status(fiber.StatusForbidden).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "LICENSE_REVOKED",
				Message: "License key has been revoked or banned",
			},
		})
	}

	if lic.IsUsed && lic.BoundUsername != "" {
		return c.Status(fiber.StatusConflict).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "LICENSE_ALREADY_USED",
				Message: "License key has already been activated and bound to an account",
			},
		})
	}

	// Hash Password with Bcrypt (one-way encryption) & Pre-hash HWID with SHA-256 (one-way encryption)
	passHash, _ := security.HashPassword(req.Password)
	hwidHash := security.HashHWID(req.HWID)

	lic.AppID = appObj.ID
	lic.BoundUsername = req.Username
	lic.BoundPasswordHash = passHash
	lic.HWIDHash = hwidHash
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

	// Issue Session JWT Token
	sessionToken, _ := security.GenerateJWT(req.Username, lic.Key, "CLIENT_USER", 24)

	repository.DB.Create(&models.AuditLog{
		AppID:      appObj.ID,
		LicenseKey: lic.Key,
		IPAddress:  c.IP(),
		Action:     "USER_LICENSE_REGISTER",
		Details:    "User account [" + req.Username + "] bound to key and HWID",
		Status:     "SUCCESS",
	})

	webhooks.SendEvent(
		"USER_LICENSE_REGISTER",
		"👤 New License Account Activated",
		fmt.Sprintf("User account `%s` activated key `%s`", req.Username, lic.Key),
		map[string]string{
			"Username": req.Username,
			"License":  lic.Key,
			"App":      appObj.Name,
			"IP":       c.IP(),
		},
	)


	respObj := models.APIResponse{
		Success: true,
		Data: fiber.Map{
			"message":       "Account registered and license activated successfully",
			"session_token": sessionToken,
			"username":      req.Username,
			"app_name":      appObj.Name,
			"expires_at":    lic.ExpiresAt,
			"hwid_bound":    hwidHash != "",
		},
	}

	respBytes, _ := json.Marshal(respObj)
	c.Set("X-Signature", security.ComputeHMAC(string(respBytes), appObj.SecretKey))
	return c.JSON(respObj)
}

// HandleLicenseUserLogin authenticates client with Username + Password + HWID for a specific App
func HandleLicenseUserLogin(c *fiber.Ctx) error {
	var req LicenseUserLoginRequest
	if err := c.BodyParser(&req); err != nil || req.Username == "" || req.Password == "" || req.AppSecret == "" {
		return c.Status(fiber.StatusBadRequest).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_INPUT",
				Message: "app_secret, username, and password are required",
			},
		})
	}

	// Verify App Secret
	var appObj models.App
	if err := repository.DB.Where("secret_key = ?", req.AppSecret).First(&appObj).Error; err != nil {
		return c.Status(fiber.StatusUnauthorized).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_APP_SECRET",
				Message: "Invalid application secret key",
			},
		})
	}

	// Find License by Bound Username
	var lic models.License
	if err := repository.DB.Where("bound_username = ? AND (app_id = ? OR app_id = '')", req.Username, appObj.ID).First(&lic).Error; err != nil {
		return c.Status(fiber.StatusUnauthorized).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_CREDENTIALS",
				Message: "Invalid username or password",
			},
		})
	}

	if lic.IsRevoked {
		return c.Status(fiber.StatusForbidden).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "ACCOUNT_REVOKED",
				Message: "Account or license key has been banned",
			},
		})
	}

	// Check Expiry
	if lic.Type == models.LicenseSubscription && lic.ExpiresAt != nil {
		if time.Now().After(*lic.ExpiresAt) {
			return c.Status(fiber.StatusForbidden).JSON(models.APIResponse{
				Success: false,
				Error: &models.APIError{
					Code:    "SUBSCRIPTION_EXPIRED",
					Message: "License subscription has expired",
				},
			})
		}
	}

	// Verify Password Hash
	if !security.CheckPasswordHash(req.Password, lic.BoundPasswordHash) {
		return c.Status(fiber.StatusUnauthorized).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_CREDENTIALS",
				Message: "Invalid username or password",
			},
		})
	}

	// Check HWID Binding
	clientHWIDHash := security.HashHWID(req.HWID)
	if lic.HWIDHash != "" && clientHWIDHash != "" && lic.HWIDHash != clientHWIDHash {
		repository.DB.Create(&models.AuditLog{
			AppID:      appObj.ID,
			LicenseKey: lic.Key,
			IPAddress:  c.IP(),
			Action:     "LOGIN_HWID_MISMATCH",
			Details:    "User [" + req.Username + "] login blocked due to HWID mismatch",
			Status:     "BLOCKED",
		})

		return c.Status(fiber.StatusForbidden).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "HWID_MISMATCH",
				Message: "Hardware ID mismatch. HWID bound to a different device.",
			},
		})
	}

	sessionToken, _ := security.GenerateJWT(req.Username, lic.Key, "CLIENT_USER", 24)

	repository.DB.Create(&models.AuditLog{
		AppID:      appObj.ID,
		LicenseKey: lic.Key,
		IPAddress:  c.IP(),
		Action:     "USER_LOGIN_SUCCESS",
		Details:    "User [" + req.Username + "] logged in successfully",
		Status:     "SUCCESS",
	})

	respObj := models.APIResponse{
		Success: true,
		Data: fiber.Map{
			"message":       "User authenticated successfully",
			"session_token": sessionToken,
			"username":      lic.BoundUsername,
			"app_name":      appObj.Name,
			"expires_at":    lic.ExpiresAt,
		},
	}

	respBytes, _ := json.Marshal(respObj)
	c.Set("X-Signature", security.ComputeHMAC(string(respBytes), appObj.SecretKey))
	return c.JSON(respObj)
}

type DeleteAppRequest struct {
	AppID string `json:"app_id"`
}

// HandleDeleteApp permanently deletes an app and its associated licenses and variables
func HandleDeleteApp(c *fiber.Ctx) error {
	rawID := c.Params("id")
	appID, _ := url.QueryUnescape(rawID)
	if appID == "" {
		appID = c.Query("app_id")
	}
	if appID == "" {
		var req DeleteAppRequest
		if err := c.BodyParser(&req); err == nil && req.AppID != "" {
			appID = req.AppID
		}
	}
	appID = strings.TrimSpace(appID)

	if appID == "" {
		return c.Status(fiber.StatusBadRequest).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_INPUT",
				Message: "app_id is required",
			},
		})
	}

	var appObj models.App
	if err := repository.DB.Where("id = ? OR name = ?", appID, appID).First(&appObj).Error; err != nil {
		return c.Status(fiber.StatusNotFound).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "NOT_FOUND",
				Message: "Application not found",
			},
		})
	}

	targetID := appObj.ID

	// Delete associated licenses & app variables
	repository.DB.Unscoped().Where("app_id = ?", targetID).Delete(&models.License{})
	repository.DB.Unscoped().Where("app_id = ?", targetID).Delete(&models.AppVariable{})

	// Delete application
	if err := repository.DB.Unscoped().Delete(&appObj).Error; err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "DELETE_ERROR",
				Message: "Failed to delete application",
			},
		})
	}

	repository.DB.Create(&models.AuditLog{
		AppID:     targetID,
		IPAddress: c.IP(),
		Action:    "APP_DELETED",
		Details:   "Application [" + appObj.Name + "] deleted by admin",
		Status:    "SUCCESS",
	})

	return c.JSON(models.APIResponse{
		Success: true,
		Data: fiber.Map{
			"message": "Application and associated licenses deleted successfully",
			"id":      targetID,
			"name":    appObj.Name,
		},
	})
}


