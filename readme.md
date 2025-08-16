# Go JWT + Casbin + Echo + GORM Example

A simple authentication and authorization server built with:

- [Echo](https://echo.labstack.com/) (HTTP framework)
- [GORM](https://gorm.io/) with PostgreSQL
- [Casbin](https://casbin.org/) (role-based access control)
- [JWT (golang-jwt v5)](https://github.com/golang-jwt/jwt)
- [Bcrypt](https://pkg.go.dev/golang.org/x/crypto/bcrypt) (password hashing)

This project demonstrates how to build a secure API with user registration, login, JWT authentication, and Casbin-based authorization.

---

## Features

✅ User registration with hashed passwords  
✅ JWT-based authentication  
✅ Casbin role-based authorization (RBAC)  
✅ Middleware for JWT parsing and Casbin enforcement  
✅ PostgreSQL database with GORM  
✅ Example protected routes (`/api/users`)  

