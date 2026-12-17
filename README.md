# GAMEVERSE

## Ishga tushirish

Talab: Node.js 20 yoki yangiroq.

```powershell
npm install
npm start
```

Ilovani `http://localhost:3000` manzilida oching. Foydalanuvchilar SQLite bazasida (`.data/gameverse.sqlite`) saqlanadi; parollar bcrypt bilan xeshlanadi. Ro‘yxatdan o‘tgan foydalanuvchilar jonli lobby chatiga, onlayn ro‘yxatga va serverda saqlanadigan reytingga kira oladi.

Portni `PORT` muhit o‘zgaruvchisi bilan almashtirish mumkin. Internetga chiqarishda HTTPS va `NODE_ENV=production` sozlang.
