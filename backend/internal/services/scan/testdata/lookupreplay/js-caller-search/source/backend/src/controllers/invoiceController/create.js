const increaseBySettingKey = require('@/middlewares/settings/increaseBySettingKey');

const create = async (req, res) => {
  await increaseBySettingKey({ settingKey: 'last_invoice_number' });
};
module.exports = create;
