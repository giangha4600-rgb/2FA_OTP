const express = require("express");
const router = express.Router();
const bcrypt = require("bcrypt");
const nodemailer = require("nodemailer");
const db = require("../config/db");

// FIX: Dùng biến môi trường, không hardcode mật khẩu
const transporter = nodemailer.createTransport({
  service: "gmail",
  auth: {
    user: process.env.GMAIL_USER,
    pass: process.env.GMAIL_PASS,
  },
});

// ========== ĐĂNG KÝ ==========

router.get("/register", (req, res) => {
  res.sendFile(process.cwd() + "/public/register.html");
});

router.post("/register", async (req, res) => {
  const { fullname, email, username, password } = req.body;

  db.get(
    "SELECT * FROM users WHERE username=? OR email=?",
    [username, email],
    async (err, row) => {
      if (err) return res.send("Lỗi server");

      if (row) return res.send("Tài khoản hoặc email đã tồn tại");

      const hash = await bcrypt.hash(password, 10);

      db.run(
        `INSERT INTO users (fullname, email, username, password) VALUES (?, ?, ?, ?)`,
        [fullname, email, username, hash],
        (err) => {
          if (err) return res.send("Lỗi đăng ký");
          res.redirect("/login");
        },
      );
    },
  );
});

// ========== ĐĂNG NHẬP ==========

router.get("/login", (req, res) => {
  res.sendFile(process.cwd() + "/public/login.html");
});

router.post("/login", (req, res) => {
  const { username, password } = req.body;

  db.get(
    "SELECT * FROM users WHERE username=?",
    [username],
    async (err, user) => {
      if (err) return res.send("Lỗi server");

      if (!user) return res.send("Không tồn tại tài khoản");

      const match = await bcrypt.compare(password, user.password);

      if (!match) return res.send("Sai mật khẩu");

      const otp = Math.floor(100000 + Math.random() * 900000).toString();
      const expire = new Date(Date.now() + 120000).toISOString();

      // FIX: Xóa OTP cũ trước, rồi mới insert OTP mới
      db.run("DELETE FROM otp_codes WHERE user_id=?", [user.id], (delErr) => {
        if (delErr) return res.send("Lỗi server");

        db.run(
          `INSERT INTO otp_codes (user_id, otp, expire_time) VALUES (?, ?, ?)`,
          [user.id, otp, expire],
          async (insertErr) => {
            if (insertErr) return res.send("Lỗi tạo OTP");

            try {
              // FIX: from dùng đúng email từ env
              await transporter.sendMail({
                from: process.env.GMAIL_USER,
                to: user.email,
                subject: "OTP đăng nhập",
                html: `
                  <h2>Mã OTP của bạn</h2>
                  <h1>${otp}</h1>
                  <p>Hiệu lực 120 giây. Không chia sẻ mã này cho ai.</p>
                `,
              });
            } catch (mailErr) {
              console.error("Lỗi gửi email:", mailErr);
              return res.send("Không thể gửi OTP, vui lòng thử lại");
            }

            req.session.userId = user.id;
            req.session.authenticated = false;
            const expireTs = new Date(expire).getTime();
            res.redirect(`/otp?expire=${expireTs}`);
          },
        );
      });
    },
  );
});

// ========== OTP ==========

router.get("/otp", (req, res) => {
  // FIX: Kiểm tra session trước khi vào trang OTP
  if (!req.session.userId) return res.redirect("/login");
  res.sendFile(process.cwd() + "/public/otp.html");
});

router.post("/verify-otp", (req, res) => {
  const { otp } = req.body;
  const userId = req.session.userId;

  // FIX: Kiểm tra userId tồn tại
  if (!userId) return res.redirect("/login");

  db.get(
    `SELECT * FROM otp_codes WHERE user_id = ? ORDER BY id DESC LIMIT 1`,
    [userId],
    (err, data) => {
      if (err) return res.redirect("/otp?msg=server_error");
      if (!data) return res.redirect("/otp?msg=not_found");

      // Kiểm tra quá số lần thử
      if (data.attempts >= 3) {
        return res.redirect("/otp?msg=too_many_attempts");
      }

      // Kiểm tra hết hạn
      if (new Date() > new Date(data.expire_time)) {
        return res.redirect("/otp?msg=expired");
      }

      if (otp !== data.otp) {
        const newAttempts = data.attempts + 1;
        db.run(`UPDATE otp_codes SET attempts = attempts + 1 WHERE id = ?`, [
          data.id,
        ]);
        // Truyền số lần sai + thời gian hết hạn thực tế xuống frontend
        const expireTs = new Date(data.expire_time).getTime();
        return res.redirect(
          `/otp?msg=wrong_otp&attempts=${newAttempts}&expire=${expireTs}`,
        );
      }

      // OTP đúng → xóa và xác thực
      db.run("DELETE FROM otp_codes WHERE id=?", [data.id], (err2) => {
        if (err2) return res.redirect("/otp?msg=server_error");

        req.session.authenticated = true;
        res.redirect("/dashboard");
      });
    },
  );
});

// ========== GỬI LẠI OTP ==========

router.get("/resend-otp", (req, res) => {
  const userId = req.session.userId;

  // FIX: Kiểm tra session
  if (!userId) return res.redirect("/login");

  db.get("SELECT * FROM users WHERE id=?", [userId], (err, user) => {
    if (err || !user) return res.redirect("/login");

    db.run("DELETE FROM otp_codes WHERE user_id=?", [user.id], async () => {
      const otp = Math.floor(100000 + Math.random() * 900000).toString();
      const expire = new Date(Date.now() + 120000).toISOString();

      db.run(
        `INSERT INTO otp_codes (user_id, otp, expire_time) VALUES (?, ?, ?)`,
        [user.id, otp, expire],
        async (insertErr) => {
          if (insertErr) return res.send("Lỗi tạo OTP");

          try {
            // FIX: from dùng đúng email từ env
            await transporter.sendMail({
              from: process.env.GMAIL_USER,
              to: user.email,
              subject: "OTP mới",
              html: `
                <h2>OTP mới của bạn</h2>
                <h1>${otp}</h1>
                <p>Hiệu lực 2 phút. Không chia sẻ mã này cho ai.</p>
              `,
            });
          } catch (mailErr) {
            console.error("Lỗi gửi email:", mailErr);
            return res.send("Không thể gửi OTP, vui lòng thử lại");
          }

          const expireTs2 = new Date(expire).getTime();
          res.redirect(`/otp?expire=${expireTs2}`);
        },
      );
    });
  });
});

// ========== DASHBOARD ==========

router.get("/dashboard", (req, res) => {
  if (!req.session.authenticated) return res.redirect("/login");
  res.sendFile(process.cwd() + "/public/dashboard.html");
});

// ========== LOGOUT ==========

router.get("/logout", (req, res) => {
  req.session.destroy(() => {
    res.redirect("/login");
  });
});

module.exports = router;
