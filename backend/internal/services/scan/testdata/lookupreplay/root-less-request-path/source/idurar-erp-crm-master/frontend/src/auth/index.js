export const resetPassword = async ({ userId, resetToken, password }) => {
  return api.post('resetpassword', { userId, resetToken, password });
};
