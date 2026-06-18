const express = require("express");
const bodyParser = require("body-parser");
const session = require("express-session");
const path = require("path");
require("dotenv").config(); // ← thêm dotenv

const app = express();

app.use(
  bodyParser.urlencoded({
    extended: true,
  }),
);

app.use(express.static(path.join(__dirname, "public")));

app.use(
  session({
    secret: process.env.SESSION_SECRET || "change_this_in_env", // ← dùng env
    resave: false,
    saveUninitialized: false,
  }),
);

// FIX: Route "/" phải đặt TRƯỚC khi mount router
app.get("/", (req, res) => {
  res.redirect("/login");
});

app.use("/", require("./routes/auth"));

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});
