# SSE 流式输出

SSE（Server-Sent Events）是服务器向浏览器单向推送文本的协议。响应头 `Content-Type` 为 `text/event-stream`，使用 chunked 传输，没有 `Content-Length`。

每一帧由若干字段行组成，以空行结束。`event` 表示事件名，`data` 表示载荷。聊天接口定义了 `meta`、`reasoning`、`delta`、`done` 四种事件。

`meta` 在调用模型前发出，包含 provider、model、dropped、est_context_tokens。`delta` 只包含本次新增的文本片段，前端需要按顺序拼接。`done` 包含 usage 和 model，是流的结束信号。

因为 HTTP 状态码在流开始时就已确定，错误只能作为 `error` 事件在流里下发，不能改成 500。

解析 SSE 时要用缓冲区保存不完整的尾巴，按空行切帧；一次读取可能包含半帧，也可能包含多帧。
