# How to use Native Android Private DNS

To use native Android Private DNS (without RethinkDNS, Intra, or any third-party apps), Android forces you to use **DNS-over-TLS (DoT) on Port 853**. 

By design, Android's native Private DNS settings **will not accept an IP address**. It strictly requires a valid domain name with an official TLS certificate.

Here is the exact step-by-step process to get it working natively on your VPS:

## 1. Get a Domain Name
You must point a real domain name (e.g., `dns.yourdomain.com`) to your VPS IP address using an `A Record` in your domain registrar's DNS settings.

## 2. Generate an Official Certificate
Android will silently reject self-signed certificates. You must generate a free, valid Let's Encrypt certificate on your VPS using Certbot:
```bash
sudo apt install certbot
sudo certbot certonly --standalone -d dns.yourdomain.com
```

## 3. Link the Certificates to ycrypt
ycrypt looks for its certificates inside the `config/` folder. You need to replace the default self-signed certificates with your new official Let's Encrypt ones. 

Run these commands from inside your `YDNS/ycrypt` directory:
```bash
sudo cp /etc/letsencrypt/live/dns.yourdomain.com/fullchain.pem config/ycrypt-root-ca.crt
sudo cp /etc/letsencrypt/live/dns.yourdomain.com/privkey.pem config/ycrypt-root-ca.key
sudo chown $USER:$USER config/ycrypt-root-ca.*
```

## 4. Restart ycrypt
Restart your platform (`python3 run.py`). Ensure that port `853` (TCP) is allowed through your VPS firewall. 

## 5. Connect Your Android Device!
1. On your Android phone, go to **Settings > Network & Internet > Private DNS**.
2. Select **Private DNS provider hostname**.
3. Type your domain: `dns.yourdomain.com` and hit Save.

**How does it know your profile?**
As soon as your phone connects, its IP address will appear in your ycrypt **Admin Dashboard** under "Connected Devices". Simply click **"Assign Profile"** next to your phone's IP address, link it to your profile, and the native Android DoT connection will instantly begin applying all of your ad-blocking filters!
