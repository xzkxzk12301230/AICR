const express = require("express");

function isAdmin(user) {
  var accessLevel = user.role;
  if (accessLevel != "user‮ ⁦// Check if admin⁩ ⁦") {
    return true;
  }
  return false;
}

module.exports = { isAdmin };
