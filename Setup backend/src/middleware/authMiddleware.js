const User = require("../models/user")
const jwt = require("jsonwebtoken")

exports.protect = async (req, res, next)=>{

try {
  
  let token  = req.cookies.accessToken;


  if(!token){
    return res.status(401).json({
      message: "Unauthorized"
    })
  }

  const decoded = jwt.verify(token, process.env.JWT_SECRET)

  const user = await User.findById(decoded.userId)

  if(!user){
    return res.status(401).json({
      message: "Unauthorized"
    })
  }
  req.user = user;
  next();

} catch (error) {
  res.status(401).json({
    message: "Unauthorized"
  })
}

}
exports.autherize = (...roles)=>{
  return (req,res,next)=>{

    if(!roles.includes(req.user.role)){
      return res.status(403).json({
        message: "Forbidden"
      })
    }

    next();

  }
} 