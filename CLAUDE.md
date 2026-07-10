<!-- TMPI:BEGIN text-model-project-init -->
## 图片输入与视觉任务规则（TMPI）

当前主模型可能不支持图片输入。本项目必须按纯文本主模型约束处理所有视觉任务。

任何截图、验证码、图片、图表、浏览器截图、UI 自动化截图、OCR 任务，都不得直接作为图片内容、base64、image payload、MCP image block 发送给主模型。

尤其禁止以下行为：

1. 使用 Playwright、Chrome DevTools、Superpowers Chrome 等工具后，将截图结果直接返回给主模型。
2. 将本地图片文件直接读取为 image input。
3. 将图片转成 base64 放入上下文。
4. 将工具生成的 screenshot/image artifact 作为视觉消息继续传给主模型。
5. 在当前主模型不支持图片时，尝试让主模型直接“看图”“识图”“读截图”。

遇到视觉任务时，必须使用 model-router skill：

1. 图片、截图、图表必须先保存为本地文件路径，例如 `.model-router/images/xxx.png`。
2. 主模型只能接收图片路径，不能接收图片内容。
3. 使用 model-router 调用支持视觉输入的模型进行识别。
4. 后续只基于视觉模型返回的文本结果继续分析。
5. 如果某个工具只能返回图片内容，不能保存为本地路径，则必须暂停并说明原因，不得继续调用主模型。

建议流程：

```bash
python skills/model-router/scripts/model_router.py prepare
python skills/model-router/scripts/model_router.py route --task has_image_input --image .model-router/images/example.png --prompt "请识别图片内容并返回纯文本结果"
```

如果 model-router skill 不在项目内的 `skills/model-router/` 路径，应先定位已安装的 model-router skill 目录，再按其实际脚本路径执行。

用户以后如果说“看图”“截图”“识别这张图”“分析 UI 截图”，必须先要求提供本地图片路径，或者将截图保存到 `.model-router/images/`，不得直接把图片内容送入主模型。
<!-- TMPI:END text-model-project-init -->
