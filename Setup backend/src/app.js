const express = require('express');
const cors = require('cors');
const cookieParser = require("cookie-parser");

const app = express();
const authRoute = require("./routes/authRoute")

app.use(cookieParser())
app.use(cors())
app.use(express.json());


app.get('/', (req, res) => {
    res.send('Hello World!');
});
app.use("/api/auth", authRoute)


module.exports = app;