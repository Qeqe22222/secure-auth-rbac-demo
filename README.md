# Secure Auth RBAC Demo

A minimal Flask project that demonstrates **secure authentication** and **role-based access control (RBAC)** with **backend-first authorization checks**.

This repo is intentionally kept small so reviewers can quickly verify how I implement access control logic.

## Features
- Session-based login/logout
- RBAC (user / admin)
- Backend authorization checks (returns **403 Forbidden** when unauthorized)
- Basic security headers + CSP (`default-src 'self'`)

## Demo Accounts
- **alice** / `Password123!` (role: user)
- **admin** / `AdminPass123!` (role: admin)

## Quick Start (Local)
```bash
pip install -r requirements.txt
python app.py
