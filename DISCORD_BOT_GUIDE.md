# 🤖 OpenAuth Discord Bot Setup & Role Security Guide

This guide details how to set up your custom **Discord Bot**, configure **Role-Based Access Control (RBAC)** to restrict bot commands to authorized staff members, and use Discord commands to **Create**, **Delete**, **List**, **Reset HWID**, and **Ban** license keys directly from your Discord server.

---

## 🛠️ Step 1: Discord Developer Portal Setup

1. Go to the [Discord Developer Portal](https://discord.com/developers/applications).
2. Click **New Application**, enter a name (e.g. `OpenAuth Security Bot`), and click **Create**.
3. Navigate to **Bot** in the left sidebar:
   - Click **Reset Token** to copy your **Bot Token**.
   - Under **Privileged Gateway Intents**, enable **Server Members Intent** and **Message Content Intent**.
4. Navigate to **General Information**:
   - Copy your **Application ID** (Client ID).

---

## 🔒 Step 2: Bot Permissions & Role-Based Security

### Recommended Discord Bot Permissions
When inviting the bot to your server, grant the following permissions:
- `Administrator` (Permission Integer: `8`) **OR**:
  - `Manage Roles` (Permission Integer: `268435456`)
  - `Send Messages` & `Embed Links` (Permission Integer: `16384`)
  - `Use Application Commands` (Permission Integer: `2147483648`)

### 🛡️ Restricting Commands to Authorized Admin/Staff Roles Only
To prevent regular Discord members from generating or deleting license keys:

1. Open your **Discord Server Settings** $\rightarrow$ **Integrations** $\rightarrow$ **Bots and Apps**.
2. Select your **OpenAuth Security Bot**.
3. Under **Command Permissions**:
   - Set `@everyone` $\rightarrow$ **Disabled** ❌ (Denies access to regular users).
   - Click **Add Roles or Members** $\rightarrow$ Select your `@Admin` or `@License Manager` staff roles $\rightarrow$ Set to **Enabled** ✅.
4. Now, only staff members with the authorized Discord role can trigger key management commands!

---

## 📋 Step 3: Discord Bot Commands Reference

All commands can be restricted to authorized server channels and staff roles:

| Command | Description | Syntax Example | Role Required |
| :--- | :--- | :--- | :--- |
| `/genkey` | Generate new license key(s) with custom prefix and validity | `/genkey prefix:VIP count:5 type:SUBSCRIPTION duration:30` | `@Admin` / `@Staff` |
| `/deletekey` | Permanently delete a license key from the system | `/deletekey key:VIP-XXXXX-XXXXX-XXXXX` | `@Admin` |
| `/listkeys` | View active license key inventory & bound user accounts | `/listkeys app:Default` | `@Admin` / `@Staff` |
| `/resetkey` | Reset HWID device binding for a customer key | `/resetkey key:VIP-XXXXX-XXXXX-XXXXX` | `@Admin` / `@Staff` |
| `/bankey` | Ban / Revoke a license key immediately | `/bankey key:VIP-XXXXX-XXXXX-XXXXX` | `@Admin` |
| `/unbankey` | Unban / Restore a revoked license key | `/unbankey key:VIP-XXXXX-XXXXX-XXXXX` | `@Admin` |
| `/stats` | Display live system metrics (total apps, active keys, audit events) | `/stats` | `@Admin` / `@Staff` |

---

## 🔗 Step 4: One-Click Authorization Link Generator

Use the following URL format to invite your bot to your Discord server:

```text
https://discord.com/oauth2/authorize?client_id=YOUR_CLIENT_ID&scope=bot%20applications.commands&permissions=8
```

> **Note**: You can also generate and copy this link directly with one click inside the **OpenAuth Web Dashboard** (`http://localhost:5070`) by clicking **Discord Bot** in the top navigation bar!
