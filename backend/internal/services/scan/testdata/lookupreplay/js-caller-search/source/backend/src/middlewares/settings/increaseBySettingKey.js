const increaseBySettingKey = async ({ settingKey }) => {
  return Setting.findOneAndUpdate({ settingKey }, { $inc: { settingValue: 1 } });
};
module.exports = increaseBySettingKey;
