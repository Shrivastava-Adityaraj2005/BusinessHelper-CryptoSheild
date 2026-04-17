"""
Business Helper — Backend API
Demand & Sales Forecasting with Real ML on User-Uploaded Data
Author: 23BCE1725 — Yerav Aaron Charan | Faculty: Mr. Sakhtivel V.
"""
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
from flask import Flask, request, jsonify, session
from flask_cors import CORS
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestRegressor, GradientBoostingRegressor
from sklearn.linear_model import LinearRegression
from sklearn.metrics import mean_absolute_error, mean_squared_error, r2_score
import traceback, warnings
warnings.filterwarnings("ignore")

app = Flask(__name__)

# ─── CRYPTOSHIELD SECURITY LAYER ──────────────────────────────────────────────
# Integrates CryptoDa attack detection as middleware for Business Helper.
# Detects: Brute Force, SYN Flood/DoS, Path Scanning, SQL Injection, XSS, etc.
# Mitigates: Temp/Permanent IP block, AES-256 encrypted logging, Email/SMS alerts.
from security import init_security, record_login_failure, record_login_success
# ──────────────────────────────────────────────────────────────────────────────

app.secret_key = "business_helper_secret_2024"
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = False

CORS(app, supports_credentials=True, origins=["http://127.0.0.1:5500", "http://localhost:5500"])

@app.before_request
def load_user_from_args():
    u = request.args.get("u")
    if u:
        session["user"] = u

USER_DATA = {}
USER_META = {}

def get_user_df():
    u = session.get("user")
    return USER_DATA.get(u), USER_META.get(u)

def get_db():
    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL
    )
    """)

    conn.commit()
    conn.close()

def detect_columns(df):
    cols = [c.lower().strip() for c in df.columns]
    orig = list(df.columns)
    def find(kws):
        for kw in kws:
            for i, c in enumerate(cols):
                if kw in c: return orig[i]
        return None
    return {
        "date":     find(["date","time","period","week","month","day","order_date","invoice"]),
        "sales":    find(["sale","revenue","amount","total","price","value","income","turnover","profit"]),
        "category": find(["category","product","item","type","segment","dept","brand","sku"]),
        "store":    find(["store","branch","location","region","shop","outlet","city","channel"]),
        "units":    find(["unit","qty","quantity","count","volume","sold","pieces"]),
    }

def clean_and_prepare(df, col_map):
    out = pd.DataFrame()
    out["date"] = pd.to_datetime(df[col_map["date"]], infer_datetime_format=True, errors="coerce")
    out = out.dropna(subset=["date"])
    sales_raw = df.loc[out.index, col_map["sales"]].astype(str).str.replace(r"[£$€,\s]","",regex=True)
    out["sales"]    = pd.to_numeric(sales_raw, errors="coerce").fillna(0)
    out["category"] = df.loc[out.index, col_map["category"]].astype(str).str.strip() if col_map["category"] else "All Products"
    out["store"]    = df.loc[out.index, col_map["store"]].astype(str).str.strip()    if col_map["store"]    else "All Stores"
    out["units"]    = pd.to_numeric(df.loc[out.index, col_map["units"]], errors="coerce").fillna(1).astype(int) if col_map["units"] else 1
    out["year"]     = out["date"].dt.year
    out["month"]    = out["date"].dt.month
    out["quarter"]  = out["date"].dt.quarter
    out["week"]     = out["date"].dt.isocalendar().week.astype(int)
    out["date_str"] = out["date"].dt.strftime("%Y-%m-%d")
    return out.dropna(subset=["sales"]).reset_index(drop=True)

FEATURE_COLS = ["month","quarter","week","year","lag1","lag2","lag3","lag7",
                "rolling_mean3","rolling_mean6","rolling_std3","month_sin","month_cos"]

def build_features(subset_df):
    df = subset_df.sort_values("date").copy()
    df["lag1"]          = df["sales"].shift(1)
    df["lag2"]          = df["sales"].shift(2)
    df["lag3"]          = df["sales"].shift(3)
    df["lag7"]          = df["sales"].shift(7)
    df["rolling_mean3"] = df["sales"].rolling(3).mean()
    df["rolling_mean6"] = df["sales"].rolling(6).mean()
    df["rolling_std3"]  = df["sales"].rolling(3).std()
    df["month_sin"]     = np.sin(2 * np.pi * df["month"] / 12)
    df["month_cos"]     = np.cos(2 * np.pi * df["month"] / 12)
    return df.dropna()


#Register
@app.route("/api/register", methods=["POST"])
def register():
    data = request.json
    username = data.get("username")
    password = data.get("password")

    if not username or not password:
        return jsonify({"success": False, "message": "Missing fields"}), 400

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM users WHERE username=?", (username,))
    if cursor.fetchone():
        return jsonify({"success": False, "message": "User already exists"}), 400

    hashed_pw = generate_password_hash(password)

    cursor.execute(
        "INSERT INTO users (username, password) VALUES (?, ?)",
        (username, hashed_pw)
    )

    conn.commit()
    conn.close()

    return jsonify({"success": True, "message": "Registered successfully"})

# ─── AUTH ────────────────────────────────────────────────────────────────────
@app.route("/api/login", methods=["POST"])
def login():
    data = request.json
    username = data.get("username")
    password = data.get("password")

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM users WHERE username=?", (username,))
    user = cursor.fetchone()

    conn.close()

    if not user or not check_password_hash(user["password"], password):
        # CryptoShield: record brute-force failure
        _ip = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown").split(",")[0].strip()
        record_login_failure(_ip)
        return jsonify({"success": False, "message": "Invalid credentials"}), 401

    # CryptoShield: clear failure count on successful login
    _ip = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown").split(",")[0].strip()
    record_login_success(_ip)

    session["user"] = username
    session.permanent = True

    return jsonify({
        "success": True,
        "user": {
            "username": username,
            "has_data": username in USER_DATA
        }
    })

@app.route("/api/logout", methods=["POST"])
def logout():
    session.pop("user",None)
    return jsonify({"success":True})

@app.route("/api/check-auth", methods=["GET"])
def check_auth():
    u = session.get("user")
    if u:
        return jsonify({
            "authenticated": True,
            "user": {
                "username": u,
                "has_data": u in USER_DATA
            }
        })
    return jsonify({"authenticated": False})

@app.route("/api/upload", methods=["POST"])
def upload_file():
    _u = request.args.get("u")
    u = session.get("user") or _u or "demo_user"
    print(f"Uploading file for user {u} (files: {request.files})")
    
    # Auto-create session user if not logged in
    if u not in USER_DATA:
        USER_DATA[u] = None
        USER_META[u] = None

    session["user"] = u
    session.permanent= True
    if "file" not in request.files: 
        return jsonify({"success":False,"message":"No file provided"}), 400
    
    file = request.files["file"]
    fname = file.filename.lower()
    try:
        if fname.endswith(".csv"):
            df = pd.read_csv(file)
        elif fname.endswith((".xlsx",".xls")):
            df = pd.read_excel(file)
        else:
            return jsonify({"success":False,"message":"Only CSV, XLSX, XLS files supported."}), 400
        if len(df) < 10:
            return jsonify({"success":False,"message":f"File has only {len(df)} rows — need at least 10."}), 400
        col_map = detect_columns(df)
        if not col_map["date"]:
            return jsonify({"success":False,"message":"Could not detect a date column. Name it: Date, Order Date, Week, Month, etc."}), 400
        if not col_map["sales"]:
            return jsonify({"success":False,"message":"Could not detect a sales column. Name it: Sales, Revenue, Amount, Total, etc."}), 400
        clean_df = clean_and_prepare(df, col_map)
        USER_DATA[u] = clean_df
        USER_META[u] = {
            "original_columns": list(df.columns),
            "col_map": col_map,
            "filename": file.filename,
            "rows": len(clean_df),
            "date_range": {"start":clean_df["date_str"].min(),"end":clean_df["date_str"].max()},
            "categories": sorted(clean_df["category"].unique().tolist()),
            "stores": sorted(clean_df["store"].unique().tolist()),
        }
        return jsonify({
            "success":True,
            "message":f"{len(clean_df)} records loaded successfully.",
            "preview":clean_df.head(5)[["date_str","category","store","sales","units"]].rename(columns={"date_str":"date"}).to_dict("records"),
            "meta":USER_META[u],
            "column_mapping":col_map,
        })
    except ValueError as ve:
        return jsonify({"success":False,"message":str(ve)}), 400
    except Exception as e:
        traceback.print_exc()
        return jsonify({"success":False,"message":f"Parse error: {str(e)}"}), 500

@app.route("/api/upload/status", methods=["GET"])
def upload_status():
    u = session.get("user")
    if u and u in USER_DATA:
        return jsonify({"has_data":True,"meta":USER_META.get(u,{})})
    return jsonify({"has_data":False})

@app.route("/api/upload/clear", methods=["POST"])
def clear_data():
    u = session.get("user")
    if u:
        USER_DATA.pop(u, None)
        USER_META.pop(u, None)
    return jsonify({"success":True})

# ─── DASHBOARD ───────────────────────────────────────────────────────────────
@app.route("/api/dashboard", methods=["GET"])
def dashboard():
    df, meta = get_user_df()
    if df is None: return jsonify({"error":"no_data"}), 400
    ly = int(df["year"].max())
    lm = int(df[df["year"]==ly]["month"].max())
    curr = df[(df["year"]==ly)&(df["month"]==lm)]
    pm = lm-1 if lm>1 else 12; py = ly if lm>1 else ly-1
    prev = df[(df["year"]==py)&(df["month"]==pm)]
    def pct(a,b): return round((a-b)/b*100,1) if b else 0
    ts=round(float(curr["sales"].sum()),2); ps=round(float(prev["sales"].sum()),2)
    tu=int(curr["units"].sum());            pu=int(prev["units"].sum())
    ao=round(ts/max(tu,1),2);               pa=round(ps/max(pu,1),2)
    MNAMES=["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"]
    monthly=df.groupby(["year","month"])["sales"].sum().reset_index().sort_values(["year","month"])
    monthly["label"]=monthly["month"].apply(lambda m:MNAMES[m-1])+" '"+monthly["year"].astype(str).str[-2:]
    return jsonify({
        "kpis":{
            "total_sales":{"value":ts,"change":pct(ts,ps)},
            "total_units":{"value":tu,"change":pct(tu,pu)},
            "avg_order":{"value":ao,"change":pct(ao,pa)},
            "active_stores":{"value":int(df["store"].nunique()),"change":0},
        },
        "monthly_trend":monthly.tail(24).to_dict("records"),
        "category_breakdown":curr.groupby("category")["sales"].sum().reset_index().sort_values("sales",ascending=False).to_dict("records"),
        "store_performance":curr.groupby("store").agg({"sales":"sum","units":"sum"}).reset_index().sort_values("sales",ascending=False).to_dict("records"),
        "dataset_info":{"filename":meta.get("filename",""),"rows":meta.get("rows",0),"date_range":meta.get("date_range",{})},
    })

# ─── FORECAST ────────────────────────────────────────────────────────────────
@app.route("/api/forecast", methods=["POST"])
def forecast():
    df, meta = get_user_df()
    if df is None: return jsonify({"error":"no_data","message":"Please upload a data file first."}), 400
    params     = request.json or {}
    category   = params.get("category", df["category"].iloc[0])
    store      = params.get("store",    df["store"].iloc[0])
    model_type = params.get("model",    "random_forest")
    horizon    = int(params.get("horizon", 12))

    subset = df[(df["category"]==category)&(df["store"]==store)].copy()
    if len(subset) < 8:
        subset = df[df["category"]==category].groupby("date_str").agg({"sales":"sum","month":"first","quarter":"first","week":"first","year":"first","date":"first"}).reset_index()
    if len(subset) < 8:
        subset = df.groupby("date_str").agg({"sales":"sum","month":"first","quarter":"first","week":"first","year":"first","date":"first"}).reset_index()
    if len(subset) < 8:
        return jsonify({"error":"insufficient_data","message":"Not enough rows for forecasting."}), 400

    feat_df = build_features(subset)
    avail   = [f for f in FEATURE_COLS if f in feat_df.columns]
    X = feat_df[avail].values
    y = feat_df["sales"].values

    split = max(int(len(X)*0.8), len(X)-max(horizon,4))
    split = min(split, len(X)-2)
    X_train,X_test = X[:split],X[split:]
    y_train,y_test = y[:split],y[split:]

    if model_type == "gradient_boosting":
        model = GradientBoostingRegressor(n_estimators=150,max_depth=4,learning_rate=0.08,random_state=42)
    elif model_type == "linear_regression":
        model = LinearRegression()
    else:
        model = RandomForestRegressor(n_estimators=120,max_depth=8,min_samples_leaf=2,random_state=42)

    model.fit(X_train, y_train)
    yp_train = model.predict(X_train)
    yp_test  = model.predict(X_test)

    mae  = round(float(mean_absolute_error(y_test, yp_test)),2)
    rmse = round(float(np.sqrt(mean_squared_error(y_test, yp_test))),2)
    r2   = round(float(r2_score(y_test, yp_test)),4)
    mape = round(float(np.mean(np.abs((y_test-yp_test)/np.maximum(np.abs(y_test),1e-8)))*100),2)

    importances = {}
    if hasattr(model,"feature_importances_"):
        importances = {k:round(float(v),4) for k,v in zip(avail,model.feature_importances_)}
    elif hasattr(model,"coef_"):
        importances = {k:round(float(v),4) for k,v in zip(avail,np.abs(model.coef_))}

    dates_col = feat_df["date_str"].tolist() if "date_str" in feat_df.columns else [str(i) for i in range(len(feat_df))]
    fit_proof = {
        "train":[{"date":d,"actual":round(float(a),2),"predicted":round(float(p),2)} for d,a,p in zip(dates_col[:split][-20:],y_train[-20:],yp_train[-20:])],
        "test": [{"date":d,"actual":round(float(a),2),"predicted":round(float(p),2)} for d,a,p in zip(dates_col[split:],y_test,yp_test)],
    }

    last_date  = pd.to_datetime(feat_df.iloc[-1]["date_str"] if "date_str" in feat_df.columns else str(feat_df.index[-1]))
    sh = feat_df["sales"].tolist()
    future_rows = []
    lag1=sh[-1]; lag2=sh[-2] if len(sh)>=2 else lag1; lag3=sh[-3] if len(sh)>=3 else lag1; lag7=sh[-7] if len(sh)>=7 else lag1
    rm3=float(np.mean(sh[-3:])); rm6=float(np.mean(sh[-6:])); rs3=float(np.std(sh[-3:])) if len(sh)>=3 else lag1*0.05
    for i in range(1,horizon+1):
        fd=last_date+pd.Timedelta(weeks=i); m=fd.month
        rv={"month":m,"quarter":(m-1)//3+1,"week":fd.isocalendar()[1],"year":fd.year,
            "lag1":lag1,"lag2":lag2,"lag3":lag3,"lag7":lag7,
            "rolling_mean3":rm3,"rolling_mean6":rm6,"rolling_std3":rs3,
            "month_sin":np.sin(2*np.pi*m/12),"month_cos":np.cos(2*np.pi*m/12)}
        pred=max(float(model.predict(np.array([[rv[f] for f in avail]]))[0]),0)
        std=rs3 if rs3>0 else pred*0.08
        future_rows.append({"date":fd.strftime("%Y-%m-%d"),"predicted_sales":round(pred,2),"lower_bound":round(max(pred-1.96*std,0),2),"upper_bound":round(pred+1.96*std,2)})
        lag7,lag3,lag2,lag1=lag3,lag2,lag1,pred; rm3=(rm3*2+pred)/3; rm6=(rm6*5+pred)/6

    historical=subset.sort_values("date")[["date_str","sales"]].rename(columns={"date_str":"date"}).tail(52).to_dict("records")
    return jsonify({
        "historical":historical,"forecast":future_rows,
        "metrics":{"mae":mae,"rmse":rmse,"r2":r2,"mape":mape},
        "model_used":model_type.replace("_"," ").title(),
        "train_size":split,"test_size":len(X_test),"n_features":len(avail),"features_used":avail,
        "feature_importance":dict(sorted(importances.items(),key=lambda x:-x[1])),
        "fit_proof":fit_proof,
    })

# ─── ANALYTICS ───────────────────────────────────────────────────────────────
@app.route("/api/analytics", methods=["GET"])
def analytics():
    df, meta = get_user_df()
    if df is None: return jsonify({"error":"no_data"}), 400
    year=int(request.args.get("year",int(df["year"].max())))
    sub=df[df["year"]==year]
    heat=sub.groupby(["category","month"])["sales"].sum().reset_index().to_dict("records")
    top_weeks=sub.groupby("week")["sales"].sum().reset_index().sort_values("sales",ascending=False).head(10).to_dict("records")
    yearly=df.groupby("year")["sales"].sum().reset_index().to_dict("records")
    return jsonify({"heatmap":heat,"promo_effect":[],"top_weeks":top_weeks,"yearly_comparison":yearly,"available_years":sorted(df["year"].unique().tolist())})

# ─── DATA TABLE ──────────────────────────────────────────────────────────────
@app.route("/api/data", methods=["GET"])
def get_data():
    df, meta = get_user_df()
    if df is None: return jsonify({"error":"no_data"}), 400
    page=int(request.args.get("page",1)); pp=int(request.args.get("per_page",20))
    cat=request.args.get("category",""); store=request.args.get("store","")
    sub=df.copy()
    if cat:   sub=sub[sub["category"]==cat]
    if store: sub=sub[sub["store"]==store]
    sub=sub.sort_values("date",ascending=False); total=len(sub)
    pg=sub.iloc[(page-1)*pp:page*pp]
    return jsonify({"data":pg[["date_str","category","store","sales","units"]].rename(columns={"date_str":"date"}).to_dict("records"),
                    "total":total,"pages":(total+pp-1)//pp,"current_page":page,
                    "categories":sorted(df["category"].unique().tolist()),"stores":sorted(df["store"].unique().tolist())})

# ─── META ─────────────────────────────────────────────────────────────────────
@app.route("/api/meta", methods=["GET"])
def api_meta():
    df, meta = get_user_df()
    if df is None: return jsonify({"has_data":False})
    return jsonify({"has_data":True,"categories":sorted(df["category"].unique().tolist()),
                    "stores":sorted(df["store"].unique().tolist()),
                    "models":["random_forest","gradient_boosting","linear_regression"],
                    "date_range":{"start":df["date_str"].min(),"end":df["date_str"].max()},
                    "rows":len(df),"filename":meta.get("filename","")})

@app.route("/api/me")
def me():
    u = session.get("user")
    if not u:
        return jsonify({"loggedIn": False}), 401
    return jsonify({"loggedIn": True, "user": u})


if __name__ == "__main__":
    print("="*62)
    print("  Business Helper — Demand & Sales Forecasting")
    print("="*62)

    init_db()

    # Activate CryptoShield security layer
    init_security(app)

    print("")
    print("  App URLs:")
    print("    http://127.0.0.1:5000                      (backend API)")
    print("    http://127.0.0.1:5000/security/dashboard   (security panel)")
    print("    http://127.0.0.1:5000/security/stats       (live JSON stats)")
    print("")

    app.run(debug=True, port=5000)
