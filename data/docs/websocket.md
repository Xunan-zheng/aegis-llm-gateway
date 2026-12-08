\# WebSocket



WebSocket 是全双工通信协议，客户端和服务器可以同时发送消息。它通过 HTTP Upgrade 建立连接，之后保持长连接。



与 SSE 相比，WebSocket 支持双向通信，但实现和运维更复杂；SSE 只能服务器向客户端单向推送。聊天场景如果只需要流式输出，SSE 更简单。

