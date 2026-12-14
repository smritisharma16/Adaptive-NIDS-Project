# AWS Cloud Deployment Guide

This guide describes how to deploy the **Cloud-Based Adaptive Network Intrusion Detection and Alert System** on AWS. *(Note: Local testing in this repository uses local MongoDB; AWS infrastructure provisioning requires valid AWS credentials and a MongoDB Atlas or Amazon DocumentDB cluster.)*

---

## Recommended AWS Architecture

1. **Frontend Static Hosting:**
   - Build `frontend/dist/` via `npm run build`.
   - Host on **Amazon S3** + **Amazon CloudFront** (HTTPS termination, SPA fallback to `/index.html`), OR serve behind **Nginx** on the application EC2 instance.
2. **Backend + C++ Engine Compute:**
   - **Amazon EC2** (Ubuntu 22.04/24.04 LTS, e.g., `t3.small` or `t3.medium`) or **AWS ECS (Fargate)** container running Node.js 20+ alongside the Linux-compiled `detection_engine` binary (`backend/detection-engine/bin/detection_engine`).
   - Placed behind an **Application Load Balancer (ALB)** with HTTPS (ACM certificate) and target health check pointing to `GET /health`.
3. **Database:**
   - **MongoDB Atlas (M0/M10)** in the same AWS region (e.g., `us-east-1` / `ap-south-1`) with VPC peering or IP allowlisting, OR **Amazon DocumentDB** (with TLS).
   - Enable `USE_TRANSACTIONS=true` when using a MongoDB Atlas replica set so `SecurityEvent` and `Alert` writes execute atomically.

---

## Step-by-Step EC2 Deployment Checklist

### 1. Build Linux C++ Engine Binary on EC2
```bash
sudo apt-get update && sudo apt-get install -y build-essential nodejs npm
cd /opt/cloud-ids/backend/detection-engine
mkdir -p bin
g++ -std=c++14 -Wall -Wextra -O2 -Isrc -o bin/detection_engine src/engine.cpp
chmod +x bin/detection_engine
```

### 2. Configure Production Environment (`/opt/cloud-ids/backend/.env`)
```env
PORT=3000
NODE_ENV=production
MONGODB_URI=mongodb+srv://<user>:<password>@<cluster>.mongodb.net/nid_alert_system?retryWrites=true&w=majority
USE_TRANSACTIONS=true
ENGINE_API_SECRET=<64-char-cryptographic-random-hex>
JWT_SECRET=<64-char-cryptographic-random-hex>
FRONTEND_URL=https://ids.yourdomain.com
ADMIN_EMAIL=admin@yourdomain.com
ADMIN_USERNAME=admin
ADMIN_PASSWORD=<strong-initial-password>
```

### 3. Systemd Service (`/etc/systemd/system/cloud-ids-backend.service`)
```ini
[Unit]
Description=Cloud IDS Node.js Backend and C++ Detection Engine
After=network.target

[Service]
Type=simple
User=ubuntu
WorkingDirectory=/opt/cloud-ids/backend
EnvironmentFile=/opt/cloud-ids/backend/.env
ExecStart=/usr/bin/node src/index.js
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

### 4. Nginx Reverse Proxy (`/etc/nginx/sites-available/cloud-ids`)
```nginx
server {
    listen 80;
    server_name ids.yourdomain.com;

    root /opt/cloud-ids/frontend/dist;
    index index.html;

    location /api/ {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location = /health {
        proxy_pass http://127.0.0.1:3000/health;
    }

    location / {
        try_files $uri $uri/ /index.html;
    }
}
```

### 5. Security Hardening on AWS
- Restrict EC2 Security Group ingress to HTTPS (`443`) from CloudFront/ALB (or HTTP `80` behind ALB), plus SSH (`22`) restricted to admin CIDR.
- Never expose `ENGINE_API_SECRET` to frontend builds or browser clients; only trusted sensor collectors on private subnets/VPN should call `/api/v1/engine/ingest/traffic`.
- Store secrets in **AWS Secrets Manager** or **SSM Parameter Store** for production CI/CD.
