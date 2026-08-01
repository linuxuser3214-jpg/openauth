package repository

import (
	"log"
	"openauth/internal/models"
	"openauth/internal/security"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

var DB *gorm.DB

func InitDB(dbPath string) (*gorm.DB, error) {
	if dbPath == "" {
		dbPath = "openauth.db"
	}

	db, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})

	if err != nil {
		return nil, err
	}

	// Auto-Migrate Schemas
	err = db.AutoMigrate(
		&models.App{},
		&models.User{},
		&models.License{},
		&models.Session{},
		&models.AppVariable{},
		&models.AuditLog{},
	)

	if err != nil {
		return nil, err
	}

	DB = db
	log.Println("[OpenAuth DB] Pure-Go SQLite Database initialized & schemas auto-migrated.")

	// Seed Default Admin and App if no users exist
	var count int64
	db.Model(&models.User{}).Count(&count)
	if count == 0 {
		hash, _ := security.HashPassword("admin123")
		admin := models.User{
			Username:     "admin",
			Email:        "admin@openauth.local",
			PasswordHash: hash,
			Role:         models.RoleAdmin,
		}
		db.Create(&admin)
		log.Println("[OpenAuth DB] Created default admin account: admin / admin123")

		// Create Default App with Secret Key
		defaultApp := models.App{
			Name:      "Default Desktop Application",
			SecretKey: "app_secret_demo_9824029482094820",
			OwnerID:   admin.ID,
		}
		db.Create(&defaultApp)
		log.Printf("[OpenAuth DB] Created default App [%s] with Secret Key: %s\n", defaultApp.Name, defaultApp.SecretKey)

		// Create sample license key
		sampleKey, _ := security.GenerateLicenseKey()
		license := models.License{
			AppID:         defaultApp.ID,
			Key:           sampleKey,
			Type:          models.LicenseLifetime,
			MaxHWIDResets: 5,
			Note:          "Default Starter License Key",
		}
		db.Create(&license)
		log.Printf("[OpenAuth DB] Created sample starter license key: %s\n", sampleKey)

		// Create sample variables
		db.Create(&models.AppVariable{
			AppID:    defaultApp.ID,
			Key:      "APP_VERSION",
			Value:    "1.0.0",
			IsSecret: false,
		})
		db.Create(&models.AppVariable{
			AppID:    defaultApp.ID,
			Key:      "MAINTENANCE_MODE",
			Value:    "false",
			IsSecret: false,
		})
	}

	return db, nil
}
