# 代理说明

本仓库是一个 Flutter 应用（Dart 3）。

## 常用命令
- 安装依赖：`flutter pub get`
- 运行测试：`flutter test`
- 代码检查：`dart analyze`

## 约定
- 状态管理统一使用 Riverpod。
- 所有用户可见文本放在 `lib/l10n/*.arb`，不要硬编码。
- 提交前请运行 `dart format .`。
- 不要修改 `lib/generated/` 下的文件，它们由 build_runner 生成。
