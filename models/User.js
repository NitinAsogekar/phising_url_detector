const mongoose = require('mongoose');

const userSchema = new mongoose.Schema(
  {
    username: {
      type: String,
      required: true,
      unique: true,
      trim: true,
      minlength: 3,
      maxlength: 32
    },
    email: {
      type: String,
      required: true,
      unique: true,
      trim: true,
      lowercase: true
    },
    passwordHash: {
      type: String,
      required: true
    },
    role: {
      type: String,
      enum: ['SOC Analyst', 'Senior Investigator', 'Threat Hunter', 'Admin'],
      default: 'SOC Analyst'
    }
  },
  { timestamps: true }
);

module.exports = mongoose.model('User', userSchema);