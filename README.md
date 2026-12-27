# SENTRIX 🛡️
### Intelligent Vulnerability Assessment & Security Monitoring Platform

KNOW THE THREAT • UNDERSTAND THE RISK • SECURE THE SYSTEM

## 🌐 Overview

SENTRIX is a full-stack cybersecurity platform developed to make website security assessment and vulnerability monitoring more accessible, understandable, and manageable.

In an increasingly connected digital world, websites and web applications face security risks that can expose sensitive information, compromise systems, and affect user trust. Identifying these weaknesses early is an important part of maintaining a secure digital environment.

SENTRIX addresses this challenge through a centralized platform that performs safe, passive security assessments, presents identified security findings, evaluates risk levels, and helps users understand how to improve their security posture.

Rather than simply displaying technical findings, SENTRIX brings security assessment, monitoring, reporting, and AI-assisted guidance together in one interactive environment.

## 🎯 Project Objectives

- Simplify the process of assessing website security.
- Identify common security misconfigurations and weaknesses.
- Present vulnerabilities according to their severity and risk.
- Help users understand security findings and possible remediation steps.
- Maintain scan history and monitor security improvements.
- Provide an organized dashboard for security analysis and reporting.
- Make cybersecurity information easier to understand through an integrated AI assistant.

## ✨ Core Features

### 1. Security Dashboard
A centralized overview of website security, featuring:
- Overall security score.
- Vulnerability distribution by severity.
- Security trends and statistics.
- Recent scan activity.
- Overview of resolved and unresolved findings.

### 2. Vulnerability Assessment
SENTRIX incorporates a safe passive scanning engine that examines publicly accessible website security information.

The scanner checks areas such as:
- HTTPS and TLS certificate configuration.
- HTTP security headers.
- Cookie security attributes.
- Exposed metadata and publicly accessible information.
- Selected network ports and web security indicators.

It supports Quick, Standard, Deep, and Custom assessment modes.

### 3. Vulnerability Management
Security findings are organized to help users understand and prioritize potential risks.

Each finding can include:
- Vulnerability name and description.
- Severity classification.
- Affected asset and endpoint.
- CWE reference and CVSS score, where available.
- Technical details and supporting evidence.
- Recommended remediation.
- Resolution status.

### 4. Reports & Analytics
The reporting section helps users understand their security assessment history through:
- Security score trends.
- Vulnerability statistics.
- Historical scan information.
- Severity-based analysis.
- Report generation and CSV export.

### 5. SENTRIX AI Assistant
An integrated AI-assisted security companion that helps users understand cybersecurity concepts and their scan information.

It provides:
- Explanations of security findings.
- Guidance on vulnerability remediation.
- General cybersecurity knowledge.
- Context-aware assistance using available scan information.

The assistant supports optional external AI provider integration and built-in analysis when provider credentials are not configured.

### 6. User Authentication & Account Management
SENTRIX includes account and session management features such as:
- User registration and login.
- Password hashing.
- Token-based authentication.
- Session management and revocation.
- Password reset functionality.
- User preferences and notification settings.

### 7. Interactive User Experience
The platform includes:
- Modern cybersecurity-themed interface.
- Dark-themed visual design.
- Interactive charts and visualizations.
- Animated backgrounds and transitions.
- Custom digital cursor effects.
- An original SENTRIX ghost assistant mascot.
- Responsive layouts.

## ⚙️ How SENTRIX Works

1. **User Authentication:** The user registers or logs into the platform.
2. **Target Selection:** The user enters a website URL they own or are authorized to assess.
3. **Security Assessment:** SENTRIX performs the selected passive security scan.
4. **Finding Analysis:** The scanner collects security indicators and evaluates potential weaknesses.
5. **Risk Visualization:** Results are organized by severity and displayed on the dashboard.
6. **Remediation:** Users review recommendations and track the resolution of findings.
7. **Monitoring & Reporting:** Scan history, security trends, and reports help users monitor improvements.

## 🧰 Technology Stack

| Layer | Technologies |
|---|---|
| Frontend | HTML5, CSS3, JavaScript |
| Backend | Node.js, Express.js |
| Database | SQLite |
| Authentication | JWT, bcryptjs |
| Security Middleware | Helmet, CORS, Express Rate Limit |
| AI Integration | Gemini / OpenAI API (optional) |
| Visualization | JavaScript-based charts |

## 🏗️ Architecture

SENTRIX follows a client-server architecture.

- **Frontend Layer:** Provides the dashboard, assessment interface, charts, reports, and assistant interface.
- **Backend Layer:** Handles API requests, authentication, scan operations, reporting, and application logic.
- **Scanning Layer:** Performs controlled passive security checks on authorized targets.
- **Database Layer:** Stores user accounts, sessions, scan records, findings, notifications, and audit information.
- **AI Layer:** Provides security-related explanations and assistance.

## 🔒 Security & Responsible Usage

SENTRIX is designed for authorized security assessment and uses passive scanning techniques.

- Scan only websites and systems you own or have explicit permission to assess.
- The scanner is not intended for destructive testing or exploitation.
- Findings should be independently verified before being treated as confirmed vulnerabilities.
- Keep API keys, authentication secrets, and sensitive configuration private.

## 🚀 Deployment (Vercel Demo)

This repository also includes `vercel.json`, `.vercelignore`, and `api/index.js` for running SENTRIX as a Vercel demo:

- Serves `index.html`, `css/`, and `js/` from `public/` (copied during the Vercel build without exposing `server/` files).
- Runs Express via `/api/index.js` (`maxDuration: 60`) with `waitUntil` from `@vercel/functions` for background passive scans.
- Uses `/tmp/sentrix.db` on Vercel and requires `JWT_SECRET` (≥24 chars) from environment variables.
- **Note:** `/tmp` SQLite storage is ephemeral per warm serverless instance, so data resets on cold starts and isn't shared across concurrent instances.

Live demo URL: `https://sentrix-demo-pi.vercel.app`

## 🚀 Deployment (Render)

This repository includes a `Dockerfile`, `.dockerignore`, and `render.yaml` Blueprint configured for Node.js 22 (`node:sqlite`).

1. In Render, click **New → Blueprint** and connect this GitHub repository (`chelseajoseph007/SENTRIX`).
2. Render automatically reads `render.yaml`, builds the Docker image, generates `JWT_SECRET`, and checks `/api/health`.
3. *(Optional)* Set `GEMINI_API_KEY` in the Render dashboard environment variables to enable live Gemini AI responses (otherwise the built-in assistant is used).
4. **SQLite persistence note:** Render's free plan uses an ephemeral filesystem (data resets on redeploys/restarts). To persist SQLite data permanently, upgrade to a paid instance, change `DB_PATH` to `/var/data/sentrix.db`, and uncomment the `disk:` block in `render.yaml`.

### Local Development

```bash
npm install
cp .env.example .env
npm start
```

Requires **Node.js >= 22.0.0**. Run automated tests with `npm test`.

## 🚀 Project Vision

The vision behind SENTRIX is to create a unified cybersecurity environment where identifying security weaknesses, understanding their impact, and tracking improvements become simpler and more accessible.

By combining vulnerability assessment, security analytics, organized reporting, and AI-assisted guidance, SENTRIX aims to bridge the gap between technical security information and practical security aware.

### SENTRIX 🛡️

**Know the Threat. Understand the Risk. Secure the System.**

*Building a smarter approach to website security.*
