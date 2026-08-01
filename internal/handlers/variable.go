package handlers

import (
	"openauth/internal/models"
	"openauth/internal/repository"

	"github.com/gofiber/fiber/v2"
)

type SaveVariableRequest struct {
	AppID    string `json:"app_id"`
	Key      string `json:"key"`
	Value    string `json:"value"`
	IsSecret bool   `json:"is_secret"`
}

// HandleGetVariable returns a single variable by key
func HandleGetVariable(c *fiber.Ctx) error {
	key := c.Params("key")
	if key == "" {
		return c.Status(fiber.StatusBadRequest).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_KEY",
				Message: "Variable key parameter is required",
			},
		})
	}

	var variable models.AppVariable
	if err := repository.DB.Where("key = ?", key).First(&variable).Error; err != nil {
		return c.Status(fiber.StatusNotFound).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "VARIABLE_NOT_FOUND",
				Message: "Variable not found",
			},
		})
	}

	return c.JSON(models.APIResponse{
		Success: true,
		Data: fiber.Map{
			"key":       variable.Key,
			"value":     variable.Value,
			"is_secret": variable.IsSecret,
		},
	})
}

// HandleGetAllVariables returns all non-secret public variables
func HandleGetAllVariables(c *fiber.Ctx) error {
	var variables []models.AppVariable
	repository.DB.Find(&variables)

	// Filter out values if secret for public list
	result := make([]fiber.Map, len(variables))
	for i, v := range variables {
		val := v.Value
		if v.IsSecret {
			val = "******** [SECRET]"
		}
		result[i] = fiber.Map{
			"id":        v.ID,
			"key":       v.Key,
			"value":     val,
			"is_secret": v.IsSecret,
		}
	}

	return c.JSON(models.APIResponse{
		Success: true,
		Data:    result,
	})
}

// HandleSaveVariable creates or updates an app variable
func HandleSaveVariable(c *fiber.Ctx) error {
	var req SaveVariableRequest
	if err := c.BodyParser(&req); err != nil || req.Key == "" {
		return c.Status(fiber.StatusBadRequest).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_INPUT",
				Message: "key is required",
			},
		})
	}

	var variable models.AppVariable
	err := repository.DB.Where("key = ?", req.Key).First(&variable).Error
	if err == nil {
		// Update
		variable.Value = req.Value
		variable.IsSecret = req.IsSecret
		repository.DB.Save(&variable)
	} else {
		// Create
		variable = models.AppVariable{
			AppID:    req.AppID,
			Key:      req.Key,
			Value:    req.Value,
			IsSecret: req.IsSecret,
		}
		repository.DB.Create(&variable)
	}

	return c.JSON(models.APIResponse{
		Success: true,
		Data:    variable,
	})
}

type DeleteVariableRequest struct {
	ID string `json:"id"`
}

// HandleDeleteVariable deletes an app variable by ID or key
func HandleDeleteVariable(c *fiber.Ctx) error {
	varID := c.Params("id")
	if varID == "" {
		var req DeleteVariableRequest
		if err := c.BodyParser(&req); err == nil && req.ID != "" {
			varID = req.ID
		}
	}

	if varID == "" {
		return c.Status(fiber.StatusBadRequest).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "INVALID_INPUT",
				Message: "Variable id or key is required",
			},
		})
	}

	var variable models.AppVariable
	if err := repository.DB.Where("id = ? OR key = ?", varID, varID).First(&variable).Error; err != nil {
		return c.Status(fiber.StatusNotFound).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "NOT_FOUND",
				Message: "Variable not found",
			},
		})
	}

	if err := repository.DB.Delete(&variable).Error; err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(models.APIResponse{
			Success: false,
			Error: &models.APIError{
				Code:    "DELETE_ERROR",
				Message: "Failed to delete variable",
			},
		})
	}

	repository.DB.Create(&models.AuditLog{
		AppID:     variable.AppID,
		IPAddress: c.IP(),
		Action:    "VARIABLE_DELETED",
		Details:   "App variable [" + variable.Key + "] deleted",
		Status:    "SUCCESS",
	})

	return c.JSON(models.APIResponse{
		Success: true,
		Data: fiber.Map{
			"message": "Variable deleted successfully",
			"key":     variable.Key,
		},
	})
}

