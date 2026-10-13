package ai

// This contract is appended even when a saved/custom Scanner prompt replaces
// the default. Old extension-only instructions must not disable a risk family.
var scannerSourceRoleInstruction = promptText("scanner_source_roles.md")
