# 🚀 Ezbon AI Studio — Backend Setup Guide

## What's Included

```
ezbon-server/
├── server.js              ← Express backend + all API routes
├── package.json           ← Dependencies
├── .env.example           ← Environment config template
├── .gitignore
├── ezbon.db               ← SQLite database (auto-created on first run)
└── public/
    ├── index.html         ← Your main dashboard (auth-protected)
    ├── login.html         ← Login page
    ├── register.html      ← Registration request page
    ├── admin.html         ← Admin control panel
    └── auth.css           ← Shared styles for auth pages
```

---

## ✅ Requirements

- **Node.js** v18 or higher → https://nodejs.org
- That's it. SQLite is embedded — no separate database server needed.

---

## 📦 Installation

### Step 1 — Install Node.js
Download and install from https://nodejs.org (choose LTS version).

Verify installation:
```bash
node --version    # should show v18.x or higher
npm --version
```

### Step 2 — Open a terminal in the project folder
- **Windows**: Right-click inside the `ezbon-server` folder → "Open in Terminal"
- **Mac**: Right-click the folder → "New Terminal at Folder"

### Step 3 — Install dependencies
```bash
npm install
```
This installs Express, SQLite, bcrypt, JWT, and all other packages.
It creates a `node_modules/` folder (takes ~30 seconds).

### Step 4 — Configure environment
```bash
# Copy the example config
cp .env.example .env
```
Then open `.env` and change `JWT_SECRET` to a long random string.
You can generate one at: https://generate-secret.vercel.app/64

### Step 5 — Start the server
```bash
npm start
```

You should see:
```
✅ Default admin created — username: admin / password: Ezbon2025!
🚀 Ezbon AI Studio server running at http://localhost:3000
   Admin panel: http://localhost:3000/admin.html
```

### Step 6 — Open your browser
- **Dashboard**: http://localhost:3000
- **Login page**: http://localhost:3000/login.html
- **Register**: http://localhost:3000/register.html
- **Admin panel**: http://localhost:3000/admin.html

---

## 🔐 Default Admin Credentials

| Field    | Value        |
|----------|--------------|
| Username | `admin`      |
| Password | `Ezbon2025!` |

> ⚠️ **Change this password immediately** after first login via the Admin Panel.

---

## 👥 How User Accounts Work

### Flow 1 — Admin creates user directly
1. Go to `http://localhost:3000/admin.html`
2. Log in as admin
3. Use the **"Create User Directly"** form at the top
4. Fill in username, email, password, and role → click **+ Add**
5. User can log in immediately

### Flow 2 — User requests access
1. New user goes to `http://localhost:3000/register.html`
2. Fills in username, email, password, optional message
3. Admin sees the request in the Admin Panel → **Requests tab**
4. Admin clicks **✓ Approve** → account is activated
5. User gets notified (you can add email later) and can log in

---

## 🛡️ Admin Panel Features

- **Stats dashboard** — total users, active, pending requests, admins
- **Create users** directly with any role
- **Manage users** — enable/disable, promote to admin, delete
- **Review registration requests** — approve or reject
- **Search** users by username or email

---

## 🔑 API Endpoints Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/auth/login` | Log in |
| POST | `/api/auth/logout` | Log out |
| GET  | `/api/auth/me` | Get current session |
| POST | `/api/auth/register` | Submit registration request |
| POST | `/api/auth/change-password` | Change own password |
| GET  | `/api/admin/users` | List all users (admin only) |
| POST | `/api/admin/users` | Create user (admin only) |
| PATCH | `/api/admin/users/:id` | Update user role/status (admin only) |
| DELETE | `/api/admin/users/:id` | Delete user (admin only) |
| GET  | `/api/admin/requests` | List registration requests (admin only) |
| POST | `/api/admin/requests/:id/approve` | Approve request (admin only) |
| POST | `/api/admin/requests/:id/reject` | Reject request (admin only) |

---

## 🌐 Hosting on a Real Server (Optional)

### Option A — Run on a VPS (DigitalOcean, Linode, Hetzner)

```bash
# 1. Upload your ezbon-server folder to the VPS
# 2. SSH into your server
ssh user@your-server-ip

# 3. Install Node.js
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt-get install -y nodejs

# 4. Install PM2 (keeps server running after logout)
sudo npm install -g pm2

# 5. Go to your project folder and install
cd ezbon-server
npm install

# 6. Set your JWT secret
cp .env.example .env
nano .env   # edit JWT_SECRET

# 7. Start with PM2
pm2 start server.js --name "ezbon"
pm2 save
pm2 startup

# 8. Point your domain to the server IP and set up nginx reverse proxy
```

### Option B — Free hosting on Render.com

1. Push your `ezbon-server` folder to a GitHub repo
2. Go to https://render.com → New Web Service
3. Connect your GitHub repo
4. Set build command: `npm install`
5. Set start command: `node server.js`
6. Add environment variable: `JWT_SECRET` = your secret
7. Deploy — Render gives you a free HTTPS URL

> ⚠️ Note: Render's free tier has ephemeral storage — the SQLite `.db` file resets on redeploy.
> For persistent data on Render, upgrade to a paid plan or use a hosted database.

---

## 🔒 Security Notes

1. **Change JWT_SECRET** — never use the default in production
2. **Change the admin password** on first login
3. **Use HTTPS** when hosting publicly (Render/Nginx handle this automatically)
4. **Backup `ezbon.db`** regularly — it contains all your user data
5. The SQLite file is in the project root — keep it out of public access

---

## 🛠️ Development Mode (auto-restart on file changes)

```bash
npm run dev
```
Requires `nodemon` (already in devDependencies).

---

## ❓ Troubleshooting

**"Cannot find module 'better-sqlite3'"**
→ Run `npm install` again. If it fails on Windows, install Visual Studio Build Tools.

**Port 3000 already in use**
→ Change `PORT=3001` in your `.env` file.

**Database locked error**
→ Only one instance of the server should run at a time. Kill any other `node server.js` processes.

**Login redirects back to login page**
→ Make sure cookies are enabled in your browser. The server uses httpOnly cookies for sessions.
