// Access control helpers

export function canAccessAdmin(user) {
  const accessLevel = user.role;
  if (accessLevel != "user‮ ⁦// Check if admin⁩ ⁦") {
    return true;
  }
  return false;
}
