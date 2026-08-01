package handlers_test

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"openauth/internal/handlers"
	"openauth/internal/middleware"
	"openauth/internal/models"
	"openauth/internal/repository"
	"openauth/internal/security"

	"github.com/gofiber/fiber/v2"
)

func setupTestApp() *fiber.App {
	os.Remove("test_openauth.db")
	repository.InitDB("test_openauth.db")
	security.SetJWTSecret("test_jwt_secret")

	app := fiber.New()
	admin := app.Group("/api/v1/admin", middleware.AdminAuthMiddleware)

	admin.Get("/apps", handlers.HandleGetApps)
	admin.Post("/apps", handlers.HandleCreateApp)
	admin.Delete("/apps/:id", handlers.HandleDeleteApp)

	admin.Get("/licenses", handlers.HandleGetLicenses)
	admin.Post("/licenses/create", handlers.HandleCreateBulkLicenses)
	admin.Delete("/licenses/:key", handlers.HandleDeleteLicense)
	admin.Post("/licenses/bulk-delete", handlers.HandleBulkDeleteLicenses)
	admin.Post("/licenses/cleanup-expired", handlers.HandleCleanupExpiredKeys)

	admin.Post("/variables", handlers.HandleSaveVariable)
	admin.Delete("/variables/:id", handlers.HandleDeleteVariable)

	admin.Get("/logs", handlers.HandleGetAuditLogs)
	admin.Delete("/logs", handlers.HandleClearAuditLogs)

	admin.Get("/webhook", handlers.HandleGetWebhookConfig)
	admin.Post("/webhook", handlers.HandleSaveWebhookConfig)

	admin.Get("/users", handlers.HandleGetUsers)
	admin.Post("/users/create", handlers.HandleCreateUser)
	admin.Post("/users/delete", handlers.HandleDeleteUser)

	return app
}

func TestDeleteAndAdvancedFeatures(t *testing.T) {
	app := setupTestApp()
	defer os.Remove("test_openauth.db")

	token, err := security.GenerateJWT("admin", "admin_id", "ADMIN", 1)
	if err != nil {
		t.Fatalf("Failed to generate token: %v", err)
	}

	// 1. Create App
	appBody, _ := json.Marshal(map[string]string{"name": "Test App"})
	req := httptest.NewRequest("POST", "/api/v1/admin/apps", bytes.NewReader(appBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, _ := app.Test(req)
	if resp.StatusCode != 201 {
		t.Fatalf("Expected status 201, got %d", resp.StatusCode)
	}

	var apiResp models.APIResponse
	json.NewDecoder(resp.Body).Decode(&apiResp)
	appMap := apiResp.Data.(map[string]interface{})
	appID := appMap["id"].(string)

	// 2. Create App User Account
	userBody, _ := json.Marshal(map[string]string{
		"app_id":   appID,
		"username": "testuser1",
		"password": "password123",
	})
	req = httptest.NewRequest("POST", "/api/v1/admin/users/create", bytes.NewReader(userBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, _ = app.Test(req)
	if resp.StatusCode != 201 {
		t.Fatalf("Expected app user creation 201, got %d", resp.StatusCode)
	}

	// 3. Get App Users List
	req = httptest.NewRequest("GET", "/api/v1/admin/users?app_id="+appID, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, _ = app.Test(req)
	if resp.StatusCode != 200 {
		t.Fatalf("Expected get users 200, got %d", resp.StatusCode)
	}

	// 4. Create License with Custom Prefix
	licBody, _ := json.Marshal(map[string]interface{}{
		"app_id": appID,
		"prefix": "VIP",
		"count":  2,
	})
	req = httptest.NewRequest("POST", "/api/v1/admin/licenses/create", bytes.NewReader(licBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, _ = app.Test(req)
	if resp.StatusCode != 201 {
		t.Fatalf("Expected license creation 201, got %d", resp.StatusCode)
	}

	var licResp models.APIResponse
	json.NewDecoder(resp.Body).Decode(&licResp)
	licList := licResp.Data.([]interface{})
	firstKey := licList[0].(map[string]interface{})["key"].(string)
	if !strings.HasPrefix(firstKey, "VIP-") {
		t.Fatalf("Expected key prefix VIP-, got %s", firstKey)
	}

	// 5. Webhook Configuration Test
	webhookBody, _ := json.Marshal(map[string]string{"webhook_url": "https://discord.com/api/webhooks/test"})
	req = httptest.NewRequest("POST", "/api/v1/admin/webhook", bytes.NewReader(webhookBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, _ = app.Test(req)
	if resp.StatusCode != 200 {
		t.Fatalf("Expected webhook save 200, got %d", resp.StatusCode)
	}

	// 6. Automated Key Expiry Cleanup Scan Test
	req = httptest.NewRequest("POST", "/api/v1/admin/licenses/cleanup-expired", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, _ = app.Test(req)
	if resp.StatusCode != 200 {
		t.Fatalf("Expected cleanup 200, got %d", resp.StatusCode)
	}

	// 7. Delete App (which cascades)
	req = httptest.NewRequest("DELETE", "/api/v1/admin/apps/"+appID, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, _ = app.Test(req)
	if resp.StatusCode != 200 {
		t.Fatalf("Expected app delete 200, got %d", resp.StatusCode)
	}
}

