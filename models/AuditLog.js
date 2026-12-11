const mongoose = require('mongoose');

const auditLogSchema = new mongoose.Schema(
  {
    length: {
      type: Number,
      required: true,
      min: 0
    },
    entropyBits: {
      type: Number,
      required: true
    },
    crackTimeEstimate: {
      type: String,
      required: true
    },
    strengthLabel: {
      type: String,
      enum: ['CRITICAL', 'WEAK', 'FAIR', 'STRONG', 'FORTRESS'],
      required: true
    },
    breachedCount: {
      type: Number,
      default: 0
    },
    auditedBy: {
      type: String,
      default: 'Anonymous'
    }
  },
  { timestamps: true }
);

auditLogSchema.index({ createdAt: -1 });

module.exports = mongoose.model('AuditLog', auditLogSchema);