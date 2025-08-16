// main.go
package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/casbin/casbin/v2"
	gormadapter "github.com/casbin/gorm-adapter/v3"
	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

var (
	jwtKey = []byte("your-secret-key") // Replace with secure key
	e      *echo.Echo
	db     *gorm.DB
)

// User model for GORM
type User struct {
	gorm.Model
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

// JWT Claims
type Claims struct {
	Username string `json:"username"`
	Role     string `json:"role"`
	jwt.RegisteredClaims
}

func main() {
	// Initialize Echo
	e = echo.New()
	e.Use(middleware.Logger())
	e.Use(middleware.Recover())

	// Initialize GORM with PostgreSQL
	dsn := "host=localhost user=postgres password=postgres dbname=postgres port=5432 sslmode=disable"
	var err error
	db, err = gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		log.Fatal("Failed to connect to database:", err)
	}
	db.AutoMigrate(&User{})

	// Initialize Casbin with GORM adapter
	adapter, err := gormadapter.NewAdapterByDB(db)
	if err != nil {
		log.Fatal("Failed to initialize Casbin adapter:", err)
	}

	// Load Casbin model and policy
	enforcer, err := casbin.NewEnforcer("model.conf", adapter)
	if err != nil {
		log.Fatal("Failed to initialize Casbin enforcer:", err)
	}

	// Load policies from DB
	if err := enforcer.LoadPolicy(); err != nil {
		log.Fatal("Failed to load Casbin policy:", err)
	}

	// Seed default permissions if not already present
	hasPolicy, _ := enforcer.HasPolicy("user", "/api/users", "GET")

	if !hasPolicy {
		_, err := enforcer.AddPolicy("user", "/api/users", "GET")
		if err != nil {
			log.Fatal("Failed to add default policy:", err)
		}
		log.Println("Added default policy: user can GET /api/users")
	}

	// Optionally: if you want an admin role too
	hasAdminPolicy, _ := enforcer.HasPolicy("admin", "/api/users", "POST")
	if !hasAdminPolicy {
		_, err := enforcer.AddPolicy("admin", "/api/users", "POST")
		if err != nil {
			log.Fatal("Failed to add admin policy:", err)
		}
		log.Println("Added default policy: admin can POST /api/users")
	}

	// Save policies back to DB
	if err := enforcer.SavePolicy(); err != nil {
		log.Fatal("Failed to save Casbin policies:", err)
	}

	// Public routes
	e.POST("/login", login)
	e.POST("/register", register)

	// Protected routes
	r := e.Group("/api")
	r.Use(customJWTMiddleware) // <-- our custom middleware
	r.Use(casbinMiddleware(enforcer))
	r.GET("/users", getUsers)
	r.POST("/users", createUser)

	// Start server
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	e.Logger.Fatal(e.Start(":" + port))
}

// customJWTMiddleware parses and validates JWTs with jwt/v5 and sets the token in context "user".
func customJWTMiddleware(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		auth := c.Request().Header.Get("Authorization")
		if auth == "" {
			return c.JSON(http.StatusUnauthorized, echo.Map{"message": "missing authorization header"})
		}
		parts := strings.Fields(auth)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			return c.JSON(http.StatusUnauthorized, echo.Map{"message": "invalid authorization header"})
		}
		tokenStr := parts[1]

		claims := new(Claims)
		token, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (interface{}, error) {
			if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
			}
			return jwtKey, nil
		})

		if err != nil || !token.Valid {
			return c.JSON(http.StatusUnauthorized, echo.Map{"message": "invalid or expired jwt"})
		}

		// store the parsed token (jwt/v5 *jwt.Token) in context under "user"
		c.Set("user", token)
		return next(c)
	}
}

// Casbin middleware (reads token from context "user")
func casbinMiddleware(enforcer *casbin.Enforcer) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			// retrieve token previously set by customJWTMiddleware
			userToken, ok := c.Get("user").(*jwt.Token)
			if !ok || userToken == nil {
				return c.JSON(http.StatusUnauthorized, echo.Map{"error": "missing token"})
			}
			claims, ok := userToken.Claims.(*Claims)
			if !ok {
				return c.JSON(http.StatusUnauthorized, echo.Map{"error": "invalid token claims"})
			}

			role := claims.Role
			obj := c.Request().URL.Path
			act := c.Request().Method

			allowed, err := enforcer.Enforce(role, obj, act)
			if err != nil {
				return c.JSON(http.StatusInternalServerError, echo.Map{"error": "Authorization error"})
			}
			if !allowed {
				return c.JSON(http.StatusForbidden, echo.Map{"error": "Forbidden"})
			}
			return next(c)
		}
	}
}

// Login handler
func login(c echo.Context) error {
	var user User
	if err := c.Bind(&user); err != nil {
		return c.JSON(http.StatusBadRequest, echo.Map{"error": "Invalid request"})
	}

	// Verify user credentials
	var dbUser User
	if err := db.Where("username = ?", user.Username).First(&dbUser).Error; err != nil {
		return c.JSON(http.StatusUnauthorized, echo.Map{"error": "Invalid credentials"})
	}

	// Check password
	if err := bcrypt.CompareHashAndPassword([]byte(dbUser.Password), []byte(user.Password)); err != nil {
		return c.JSON(http.StatusUnauthorized, echo.Map{"error": "Invalid credentials"})
	}

	// Generate JWT
	now := time.Now()
	claims := &Claims{
		Username: dbUser.Username,
		Role:     dbUser.Role,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(now.Add(40 * time.Second)),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now.Add(-time.Minute)), // small buffer
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString(jwtKey)
	if err != nil {
		return c.JSON(http.StatusInternalServerError, echo.Map{"error": "Could not generate token"})
	}

	return c.JSON(http.StatusOK, echo.Map{"token": tokenString})
}

// Register handler
func register(c echo.Context) error {
	var user User
	if err := c.Bind(&user); err != nil {
		return c.JSON(http.StatusBadRequest, echo.Map{"error": "Invalid request"})
	}

	// Hash password
	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(user.Password), bcrypt.DefaultCost)
	if err != nil {
		return c.JSON(http.StatusInternalServerError, echo.Map{"error": "Failed to hash password"})
	}
	user.Password = string(hashedPassword)

	// Set default role
	user.Role = "user"

	if err := db.Create(&user).Error; err != nil {
		return c.JSON(http.StatusInternalServerError, echo.Map{"error": "Failed to create user"})
	}
	return c.JSON(http.StatusCreated, user)
}

// Get users handler
func getUsers(c echo.Context) error {
	var users []User
	if err := db.Find(&users).Error; err != nil {
		return c.JSON(http.StatusInternalServerError, echo.Map{"error": "Failed to fetch users"})
	}
	return c.JSON(http.StatusOK, users)
}

// Create user handler (for admin use)
func createUser(c echo.Context) error {
	var user User
	if err := c.Bind(&user); err != nil {
		return c.JSON(http.StatusBadRequest, echo.Map{"error": "Invalid request"})
	}

	// Hash password
	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(user.Password), bcrypt.DefaultCost)
	if err != nil {
		return c.JSON(http.StatusInternalServerError, echo.Map{"error": "Failed to hash password"})
	}
	user.Password = string(hashedPassword)

	if err := db.Create(&user).Error; err != nil {
		return c.JSON(http.StatusInternalServerError, echo.Map{"error": "Failed to create user"})
	}
	return c.JSON(http.StatusCreated, user)
}
