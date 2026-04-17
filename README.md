# 🧠 Business Helper — Demand & Sales Forecasting

> **ML-powered retail sales forecasting system** | Python + Flask backend · Electron-style HTML/JS frontend

---

## 📁 Project Structure

```
business-helper/
├── backend/
│   ├── app.py              ← Flask API server (ML models live here)
│   └── requirements.txt    ← Python dependencies
└── frontend/
    ├── login.html          ← Login page
    ├── dashboard.html      ← KPI overview dashboard
    ├── forecast.html       ← ML forecast interface
    ├── analytics.html      ← Deep analytics & heatmaps
    ├── data.html           ← Paginated data explorer
    └── assets/
        ├── css/shared.css  ← Global design system
        └── js/shared.js    ← Shared utilities & auth
```

---

## 🚀 Quick Start

### 1. Install Python Dependencies

```bash
cd backend
pip install -r requirements.txt
```

### 2. Start the Backend Server

```bash
python app.py
```
> Server starts at **http://localhost:5000**

### 3. Open the Frontend

Open `frontend/login.html` in your browser.  
*(Or use VS Code Live Server / any static file server)*

### 🔐 Demo Credentials

| Username | Password  | Role     |
|----------|-----------|----------|
| admin    | admin123  | Admin    |
| demo     | demo123   | Analyst  |

---

## ✨ Features

| Page | Feature |
|------|---------|
| **Login** | Authenticated session, animated UI, credential hints |
| **Dashboard** | Live KPIs, monthly trend chart, category donut, store bars |
| **Forecast** | 3 ML models, configurable horizon, confidence intervals, metrics table |
| **Analytics** | YoY comparison, heatmap (category × month), promotion lift, stacked area |
| **Data Explorer** | Paginated table, category/store filters, sortable columns |

---

## 🤖 ML Models

### Random Forest Regressor
- 100 estimators, lag features (1, 2, 4 weeks), rolling mean
- Best for: capturing non-linear seasonal patterns

### Gradient Boosting Regressor  
- Sequential error correction, strong on trend + seasonality
- Best for: high-accuracy point estimates

### Linear Regression
- Baseline model, interpretable coefficients
- Best for: understanding feature importance

### Features Used
- Week, Month, Quarter, Year
- Lag-1, Lag-2, Lag-4 sales
- 4-week rolling mean
- Promotion flag
- Temperature (seasonal proxy)

---

## 📊 API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/login` | Authenticate user |
| POST | `/api/logout` | End session |
| GET | `/api/dashboard` | KPIs + charts data |
| POST | `/api/forecast` | Run ML forecast |
| GET | `/api/analytics` | Analytics data by year |
| GET | `/api/data` | Paginated raw data |
| GET | `/api/meta` | Categories, stores, models |

---

## 🎨 Tech Stack

| Layer | Technology |
|-------|-----------|
| Backend | Python · Flask · Flask-CORS |
| ML | scikit-learn · pandas · numpy |
| Frontend | HTML5 · CSS3 · Vanilla JS |
| Charts | Chart.js 4 |
| Fonts | Syne · DM Sans (Google Fonts) |

---

## 📝 Assignment Details

- **Project**: Business Helper — Demand and Sales Forecasting  
- **Register**: 23BCE1725  
- **Faculty**: Mr. Sakhtivel V.
