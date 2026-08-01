package handlers

import (
	"openauth/internal/models"
	"openauth/internal/repository"
	"openauth/internal/security"

	"github.com/gofiber/fiber/v2"
)

type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type RegisterRequest struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

// HandleLogin processes user authentication
func HandleLogin(c *fiber.Ctx) error {
	var req LoginRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_INPUT",
				Message: "Invalid JSON request payload",
			},
		})
	}

	var user models.User
	if err := repository.DB.Where("username = ? OR email = ?", req.Username, req.Username).First(&user).Error; err != nil {
		return c.Status(fiber.StatusUnauthorized).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_CREDENTIALS",
				Message: "Invalid username or password",
			},
		})
	}

	if user.IsBanned {
		return c.Status(fiber.StatusForbidden).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "USER_BANNED",
				Message: "Account has been suspended or banned",
			},
		})
	}

	if !security.CheckPasswordHash(req.Password, user.PasswordHash) {
		return c.Status(fiber.StatusUnauthorized).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_CREDENTIALS",
				Message: "Invalid username or password",
			},
		})
	}

	token, err := security.GenerateJWT(user.ID, "", string(user.Role), 72)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "TOKEN_GEN_ERROR",
				Message: "Failed to generate authentication token",
			},
		})
	}

	// Audit Log
	repository.DB.Create(&models.AuditLog{
		IPAddress: c.IP(),
		Action:    "USER_LOGIN",
		Details:   "User " + user.Username + " logged in successfully",
		Status:    "SUCCESS",
	})

	return c.JSON(models.APIResponse{
		Success: true,
		Data: fiber.Map{
			"token": token,
			"user": fiber.Map{
				"id":       user.ID,
				"username": user.Username,
				"email":    user.Email,
				"role":     user.Role,
			},
		},
	})
}

// HandleRegister registers new user account
func HandleRegister(c *fiber.Ctx) error {
	var req RegisterRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_INPUT",
				Message: "Invalid request payload",
			},
		})
	}

	if req.Username == "" || req.Email == "" || req.Password == "" {
		return c.Status(fiber.StatusBadRequest).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "MISSING_FIELDS",
				Message: "Username, email, and password are required",
			},
		})
	}

	hash, err := security.HashPassword(req.Password)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "HASH_ERROR",
				Message: "Failed to hash password",
			},
		})
	}

	user := models.User{
		Username:     req.Username,
		Email:        req.Email,
		PasswordHash: hash,
		Role:         models.RoleUser,
	}

	if err := repository.DB.Create(&user).Error; err != nil {
		return c.Status(fiber.StatusConflict).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "USER_EXISTS",
				Message: "Username or email already registered",
			},
		})
	}

	return c.Status(fiber.StatusCreated).JSON(models.APIResponse{
		Success: true,
		Data: fiber.Map{
			"message": "User registered successfully",
			"user_id": user.ID,
		},
	})
}
