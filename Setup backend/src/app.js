const express = require('express');
const cors = require('cors');
const cookieParser = require("cookie-parser");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

const app = express();
const authRoute = require("./routes/authRoute")

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, 
  max: 10,
  message: "Too many attempts. Try again later.",
});

app.use(helmet())
app.use(cookieParser())
app.use(cors({
  origin: "http://localhost:500",
  credentials: true
}));
app.use(express.json());


app.get('/', (req, res) => {
    res.send('Hello World!');
});
app.use("/api/auth", authLimiter, authRoute)


module.exports = app;