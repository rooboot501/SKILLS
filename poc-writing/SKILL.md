---
name: poc-writing
description: 高质量PoC编写指南，涵盖准确性、通用性、无害性、随机性四大原则。用于编写、审查或改进漏洞检测PoC（RCE、SQL注入、文件上传、文件读取、命令执行等），降低误报与漏报。
---

# 高质量 PoC 编写指南

## 四大核心原则（按优先级排序）

1. **准确性** — 降低误报和漏报
2. **通用性** — 兼顾不同平台与环境
3. **无害性** — 不对目标系统造成损害
4. **随机性** — 避免固定特征与敏感信息

---

## 一、准确性

严禁仅依赖单一检测方法。必须结合多个条件共同断言漏洞是否存在。

### 检测方法（按推荐程度从高到低）

#### A. 可预测变化检测（强烈推荐）

发送的 payload 产生的结果是预先可知的，匹配该结果即可精确判断。

**代码执行 (RCE)：**

| Payload | 匹配规则 |
|---------|---------|
| print({{randint(8)}} * {{randint(8)}}) | 匹配两个随机数相乘的积 |
| print("{{randstr(8)}}" + "{{randstr(8)}}") | 匹配字符串拼接结果 |
| print(md5({{randstr(16)}})) | 预先计算 MD5，匹配哈希值 |
| printf("{{randstr(16)}}%%{{randstr(16)}}") | 输出会少一个 %，匹配 andstr%randstr |

**命令执行：**

| 平台 | Payload | 匹配规则 |
|------|---------|---------|
| Linux | expr {{randint(8)}} - {{randint(7)}} | 匹配相减结果 |
| Linux | echo aaaa""bbbb | 匹配 aaabbbb（拼接输出） |
| Windows | set /a {{randint(8)}}-{{randint(7)}} && call echo %result% | 匹配相减结果 |

**SQL 注入：**

| Payload | 匹配规则 |
|---------|---------|
| select md5({{randstr(16)}}) | 预先计算 MD5，在响应中匹配 |
| select concat('{{randstr(8)}}','{{randstr(8)}}') | 匹配字符串拼接结果 |

**文件读取：**

| Payload | 匹配规则 |
|---------|---------|
| /etc/passwd 内容 | 正则：oot:.*:0:0: |

#### B. 关键字匹配（谨慎使用）

在响应体中搜索特定关键字。

**常见误报场景：**
- 目标页面本身就包含该关键字（如目标恰好是 phpinfo 页面，你却在匹配 phpinfo 特征）
- 目标站点将你的输入原样回显在响应 body 中（如用 echo {{randstr(16)}} 匹配随机字符串，httpbin.org 类站点就会误报）

**对策：** 必须与其他检测方法组合使用，不可单独依赖。

#### C. 特征码识别（严禁单独使用）

匹配 HTTP 状态码、响应头等固定模式。

**严禁仅凭 HTTP 状态码判断漏洞是否存在**——必然产生大量误报。

---

## 二、通用性

### 能用代码执行，就不用系统命令

- 如果漏洞支持代码执行（如 PHP eval），不要退而求其次去调用 system() / exec() / shell 命令
- 代码级 payload 天然跨平台，shell 命令则绑定操作系统

**反面示例（ThinkPHP RCE）：**
`
system('id')  // 仅 Linux 有效，可能命中 disable_functions 或 WAF
`

**正面示例：**
`
print({{randint(8)}} * {{randint(8)}})  // 跨平台，不触发安全策略
`

### 考虑安全防护机制

目标环境可能存在：
- PHP disable_functions
- WAF（Web 应用防火墙）
- IDS/IPS

设计 payload 时尽量绕开这些机制。对于反序列化漏洞，PoC 中建议用打印随机字符串检测，而非直接执行命令。

### 无法通用检测时

分别发送 Windows 和 Linux 两套 payload，各自检测。

---

## 三、无害性

PoC 严禁以下操作：
- 插入、删除、篡改目标数据
- 留下持久化文件（除非自清理）
- 造成拒绝服务或资源耗尽

### 文件上传自删除模板

上传文件验证成功后，访问该文件时应触发自删除：

**PHP：**
`php
<?php echo md5(233);unlink(__FILE__);?>
`

**ASP：**
`sp
<%
Response.Write chr(101)&chr(49)&chr(54)&chr(53)&chr(52)&chr(50)&chr(49)&chr(49)&chr(49)&chr(48)&chr(98)&chr(97)&chr(48)&chr(51)&chr(48)&chr(57)&chr(57)&chr(97)&chr(49)&chr(99)&chr(48)&chr(51)&chr(57)&chr(51)&chr(51)&chr(55)&chr(51)&chr(99)&chr(53)&chr(98)&chr(52)&chr(51)
CreateObject("Scripting.FileSystemObject").DeleteFile(server.mappath(Request.ServerVariables("SCRIPT_NAME")))
%>
`

**ASPX：**
`spx
<%@Page Language="C#"%>
<%
Response.Write(System.Text.Encoding.GetEncoding(65001).GetString(System.Convert.FromBase64String("ZTE2NTQyMTExMGJhMDMwOTlhMWMwMzkzMzczYzViNDM=")));
System.IO.File.Delete(Request.PhysicalPath);
%>
`

**JSP：**
`jsp
<% out.println(new String(new sun.misc.BASE64Decoder().decodeBuffer("ZTE2NTQyMTExMGJhMDMwOTlhMWMwMzkzMzczYzViNDM=")));
new java.io.File(application.getRealPath(request.getServletPath())).delete(); %>
`

**JSPX：**
`jspx
<jsp:root xmlns="http://www.w3.org/1999/xhtml" version="2.0" xmlns:jsp="http://java.sun.com/JSP/Page" xmlns:c="http://java.sun.com/jsp/jstl/core">
<jsp:directive.page contentType="text/html;charset=UTF-8" language="java" />
<jsp:scriptlet>out.println(new String(new sun.misc.BASE64Decoder().decodeBuffer("ZTE2NTQyMTExMGJhMDMwOTlhMWMwMzkzMzczYzViNDM=")));
new java.io.File(application.getRealPath(request.getServletPath())).delete();</jsp:scriptlet></jsp:root>
`

---

## 四、随机性

### 规则
- Payload 中禁止出现固定字符串、个人信息、公司标识
- 所有值必须随机生成（随机字符串、随机整数及其哈希值）
- 每次执行 PoC 应产生不同的 payload

### 好处
- 模拟真实攻击的变异性，提高检测准确率
- 规避安全设备的特征库识别
- 提升不同环境、版本的兼容性

### 实现方式
- 随机字符串：{{randstr(N)}}，N 为长度（推荐 8、16）
- 随机整数：{{randint(N)}}，N 为最大值
- 哈希函数：md5({{randstr(16)}})、sha256(...)、base64 编码随机值

---

## PoC 编写检查清单

交付前逐项确认：

- [ ] 以可预测变化检测为主要判断手段
- [ ] 至少结合两种检测条件共同断言
- [ ] 未单独依赖 HTTP 状态码
- [ ] 优先使用代码执行而非系统命令
- [ ] 兼顾 Linux 和 Windows（或分平台发送 payload）
- [ ] 上传文件在验证后能自删除
- [ ] 无固定字符串、个人信息或公司标识
- [ ] 每次执行 payload 值均随机
- [ ] 对目标系统无持久化副作用
- [ ] 不会触发常见 WAF/IDS 签名
