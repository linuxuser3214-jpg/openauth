package middleware

import (
	"openauth/internal/models"
	"openauth/internal/security"
	"strings"

	"github.com/gofiber/fiber/v2"
)

// AdminAuthMiddleware validates JWT token for admin routes
func AdminAuthMiddleware(c *fiber.Ctx) error {
	authHeader := c.Get("Authorization")
	if authHeader == "" {
		// Fallback check query string or header
		authHeader = c.Get("X-Admin-Token")
	}

	if authHeader == "" {
		return c.Status(fiber.StatusUnauthorized).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "UNAUTHORIZED",
				Message: "Admin authentication required. Please log in.",
			},
		})
	}

	tokenStr := strings.TrimPrefix(authHeader, "Bearer ")
	claims, err := security.ValidateJWT(tokenStr)
	if err != nil {
		return c.Status(fiber.StatusUnauthorized).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_TOKEN",
				Message: "Session expired or invalid token",
			},
		})
	}

	if claims.Role != string(models.RoleAdmin) && claims.Role != "ADMIN" {
		return c.Status(fiber.StatusForbidden).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "FORBIDDEN",
				Message: "Administrator privileges required",
			},
		})
	}

	c.Locals("userID", claims.UserID)
	c.Locals("userRole", claims.Role)
	return c.Next()
}
