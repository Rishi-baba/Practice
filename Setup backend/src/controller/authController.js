const User = require("../models/user")
const jwt = require("jsonwebtoken")
const bcrypt = require('bcryptjs');

exports.register = async (req, res)=>{

  try{
    const {name, email, password} = req.body;

    if(!name || !email || !password) {
      return res.status(400).json({
        message: "All fields are required",
      });
    }

    const existingUser = await User.findOne({email})

    if(existingUser){
      return res.status(400).json({
        message: "Email already exists"
      })
    }

    const user = await User.create({
      name,
      email,
      password,
    })

    const token = jwt.sign(
      {userId: user._id},
      process.env.JWT_SECRET,
      {expiresIn: "15m"}
    )

    res.cookie("token", token,{
      httpOnly: true,
      secure: false, // Set to true in production with HTTPS
      sameSite: "strict",
      maxAge: 15 * 60 * 1000,
    })

    res.status(201).json({
      success:true,
      message: "User registered successfully",
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role,
      },
    })
    
  }catch(error){
    console.error("Error in register controller:", error);
    res.status(500).json({message: "Server error"})
  }

}

exports.login = async (req, res)=>{
  try {

    const {email, password} =req.body;

    if(!email || !password){
      return res.status(400).json({
        message: "All fields are required"
      })
    }

    const user = await User.findOne({email}).select("+password")

    if(!user){
      return res.status(400).json({
        message: "Invalid credentials"
      })
    }

    const isMatch = await bcrypt.compare(password, user.password)

    if(!isMatch){
      return res.status(400).json({
        message: "Invalid credentials"
      })
    }

    const token = jwt.sign(
      {userId: user._id},
      process.env.JWT_SECRET,
      {expiresIn: "15m"}
    )

    res.cookie("token", token,{
      httpOnly: true,
      secure: false, // Set to true in production with HTTPS
      sameSite: "strict",
      maxAge: 15 * 60 * 1000,
    })

    res.status(200).json({
      success:true,
      message: "User logged in successfully",
      userL:{
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role,
      },
    })

  } catch (error) {
    console.error("Error in login controller:", error);
    res.status(500).json({message: "Server error"})
  }
}

exports.getProfile = async (req, res)=>{
  try {
    res.json({
      success: true,
      user: req.user,
    });
  } catch (error) {
    res.status(500).json({message: "Server error"})
  }
}

exports.logout = async (req,res)=>{
  try {
    
    res.clearCookie("token",{
      httpOnly: true,
      secure: false, // Set to true in production with HTTPS
      sameSite: "strict",
    })

    return res.status(200).json({
      success: true,
      message: "Logged out successfully"
    });

  } catch (error) {
    res.status(500).json({message: "Server error"})
  }
  
}