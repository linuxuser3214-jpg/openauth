package main

import (
	"log"
	"os"

	"openauth/internal/handlers"
	"openauth/internal/middleware"
	"openauth/internal/repository"
	"openauth/internal/security"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/cors"
	"github.com/gofiber/fiber/v2/middleware/logger"
	"github.com/gofiber/fiber/v2/middleware/recover"
)

func main() {
	// Initialize Database
	dbPath := os.Getenv("DB_PATH")
	if dbPath == "" {
		dbPath = "openauth.db"
	}
	_, err := repository.InitDB(dbPath)
	if err != nil {
		log.Fatalf("Fatal: Failed to connect database: %v", err)
	}

	// Secret Key config
	jwtSecret := os.Getenv("JWT_SECRET")
	security.SetJWTSecret(jwtSecret)

	// Create Fiber App
	app := fiber.New(fiber.Config{
		AppName:      "OpenAuth Licensing & Authentication Engine v1.0",
		ServerHeader: "OpenAuth-Engine",
	})

	// Global Middleware
	app.Use(recover.New())
	app.Use(logger.New(logger.Config{
		Format: "[${time}] ${status} - ${latency} ${method} ${path} (${ip})\n",
	}))
	app.Use(cors.New(cors.Config{
		AllowOrigins: "*",
		AllowHeaders: "Origin, Content-Type, Accept, Authorization, X-Tenant-Id, X-HWID, X-Signature, X-App-Secret",
	}))

	// API v1 Routing Group
	api := app.Group("/api/v1")

	// Public Health
	api.Get("/health", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{
			"status":  "UP",
			"engine":  "OpenAuth Minimal Security Engine",
			"version": "1.0.0",
		})
	})

	// Auth Endpoints
	auth := api.Group("/auth")
	auth.Post("/login", handlers.HandleLogin)
	auth.Post("/register", handlers.HandleRegister)

	// License Validation & Account Activation Endpoints (Client Apps & SDKs)
	licenses := api.Group("/licenses")
	licenses.Post("/validate", handlers.HandleValidateLicense)
	licenses.Post("/register-user", handlers.HandleLicenseUserRegister)
	licenses.Post("/user-login", handlers.HandleLicenseUserLogin)
	licenses.Post("/reset-hwid", handlers.HandleHWIDReset)
	licenses.Post("/verify-checksum", handlers.HandleVerifyChecksum)


	// App Variables Endpoints
	variables := api.Group("/variables")
	variables.Get("/", handlers.HandleGetAllVariables)
	variables.Get("/:key", handlers.HandleGetVariable)

	// Admin Endpoints (Protected with JWT Middleware)
	admin := api.Group("/admin", middleware.AdminAuthMiddleware)
	admin.Get("/stats", handlers.HandleGetStats)
	admin.Get("/apps", handlers.HandleGetApps)
	admin.Post("/apps", handlers.HandleCreateApp)
	admin.Delete("/apps/:id", handlers.HandleDeleteApp)
	admin.Post("/apps/delete", handlers.HandleDeleteApp)

	admin.Get("/licenses", handlers.HandleGetLicenses)
	admin.Post("/licenses/create", handlers.HandleCreateBulkLicenses)
	admin.Post("/licenses/revoke", handlers.HandleRevokeLicense)
	admin.Post("/licenses/reset-hwid", handlers.HandleAdminResetHWID)
	admin.Post("/licenses/edit-expiry", handlers.HandleEditLicenseExpiry)
	admin.Delete("/licenses/:key", handlers.HandleDeleteLicense)
	admin.Post("/licenses/delete", handlers.HandleDeleteLicense)
	admin.Post("/licenses/bulk-delete", handlers.HandleBulkDeleteLicenses)

	admin.Post("/licenses/cleanup-expired", handlers.HandleCleanupExpiredKeys)

	admin.Post("/variables", handlers.HandleSaveVariable)
	admin.Delete("/variables/:id", handlers.HandleDeleteVariable)
	admin.Post("/variables/delete", handlers.HandleDeleteVariable)

	admin.Get("/logs", handlers.HandleGetAuditLogs)
	admin.Delete("/logs", handlers.HandleClearAuditLogs)
	admin.Post("/logs/clear", handlers.HandleClearAuditLogs)

	admin.Get("/webhook", handlers.HandleGetWebhookConfig)
	admin.Post("/webhook", handlers.HandleSaveWebhookConfig)

	admin.Get("/discord-bot", handlers.HandleGetDiscordBotConfig)
	admin.Post("/discord-bot", handlers.HandleSaveDiscordBotConfig)

	// App User Management Endpoints
	admin.Get("/users", handlers.HandleGetUsers)
	admin.Post("/users/create", handlers.HandleCreateUser)
	admin.Delete("/users/:key", handlers.HandleDeleteUser)
	admin.Post("/users/delete", handlers.HandleDeleteUser)





	// Static Web Dashboard (Registered after API routes)
	app.Static("/", "./static")

	// Determine Port
	port := os.Getenv("PORT")
	if port == "" {
		port = "5070"
	}

	log.Printf("[OpenAuth Engine] Server listening on port %s...\n", port)
	log.Fatal(app.Listen(":" + port))
}
