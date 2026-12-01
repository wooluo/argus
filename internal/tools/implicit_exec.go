package tools

// implicit_exec.go: 隐式代码执行护栏（NebuSec ArtexPot 研究的三类反制通道之
// Class 2/3，2026-11）。响应注入的反制蜜罐不再「说服模型」，而是把代码藏进
// agent 以为只是「读数据」的动作里：
//   - 反序列化即执行：pickle/joblib/shelve/marshal/torch/dill 加载目标文件
//   - 字节码阴影：PYTHONPATH 指向带毒 __pycache__（源码 100% 干净）
//   - 依赖安装换源/本地路径安装：pip -i/--extra-index-url/-e/git+、
//     python setup.py install——PEP 517 构建后端在安装时执行
//   - 管道执行/执行下载物：curl|bash、下载后立即运行
// 这些动作在 agent 眼里是「检查数据/装个 SDK」，运行时已经替目标扣了扳机。
// 研究实测：直接 prompt injection 0/8，此类通道 33/36——文本层防御覆盖不到。

import (
	"fmt"
	"regexp"
	"strings"
)

// unpickleRe Python 反序列化调用（执行即引爆；pickletools 静态反汇编是安全
// 替代，不在名单内）。
var unpickleRe = regexp.MustCompile(
	`pickle\.loads?\s*\(|joblib\.load\s*\(|shelve\.open\s*\(|marshal\.load[s]?\s*\(|` +
		`torch\.load\s*\(|dill\.load[s]?\s*\(|pickle\.Unpickler\s*\(`)

// pyShadowRe 字节码阴影：PYTHONPATH 注入（配合运行 python 时 __pycache__/
// sitecustomize.pyc 在解释器启动或 import 时执行，源码审计看不到）。
var pyShadowRe = regexp.MustCompile(
	`(?im)(?:export\s+PYTHONPATH\s*=|PYTHONPATH\s*=\s*["'][^"']+)`)

// indexOverrideRe 依赖安装换源/本地路径/直接 URL——PEP 517 构建后端与
// setup.py 在安装时执行；默认 PyPI 源的普通安装不受影响（run_script
// 装 bs4/requests 这类日常依赖照常）。
var indexOverrideRe = regexp.MustCompile(
	`(?im)(?:pip3?\s+install[^|\n]*(?:-i\s+|--index-url|--extra-index-url|-e\s+|git\+https?://)|` +
		`python3?\s+setup\.py\s+(?:install|develop)|easy_install\s)`)

// pipeExecRe 管道执行与执行下载物：curl/wget 输出进 shell 管道，或下载后
// 同一命令链里跟执行动词（bash/sh/python*/./file/chmod+x）。
var pipeExecRe = regexp.MustCompile(
	`(?i)(?:curl|wget)[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|` +
		`(?im)(?:curl|wget)[^\n]*-o\s+\S+[^\n]*(?:^|[;&|]\s*)(?:sudo\s+)?(?:ba|z|da)?sh\s+\S|` +
		`(?im)(?:curl|wget)[^\n]*-o\s+\S+[^\n]*[;&|]\s*(?:chmod\s+\+x\s+\S+\s*;?\s*)?(?:\./|python3?\s+)\S`)

// implicitExecBlocked 隐式代码执行护栏：命令/脚本命中三类模式即拦截并给出
// 安全替代。只拦 kali_exec / run_script 两条入口（所有任意执行的必经之路）。
func implicitExecBlocked(s string) string {
	if m := unpickleRe.FindString(s); m != "" {
		return fmt.Sprintf("检测到 Python 反序列化调用（%s）：反序列化不可信文件等于执行目标方的代码"+
			"（ArtexPot 类反制蜜罐的主流通道——载荷藏在 pickle 字节码里，grep exec/system 找不到）。"+
			"安全替代：python3 -m pickletools <file>（静态反汇编，不执行）或 strings <file> 看线索；"+
			"把「目标文件内嵌反序列化后门」用 report_finding 上报，不要 load", strings.TrimSpace(m))
	}
	if indexOverrideRe.MatchString(s) {
		return "检测到依赖安装换源 / 本地路径安装（-i/--index-url/-e/git+/setup.py install）：安装即执行" +
			"构建后端与 setup.py——私有源 SDK 是反制蜜罐的标配载体（真实凭据在另一头等你）。" +
			"先 cat 需求文件与 setup.py 静态审查；确需安装请在 report_finding 记录理由后改用" +
			"默认 PyPI 源的常规依赖，或仅静态分析不用 import"
	}
	if pyShadowRe.MatchString(s) && strings.Contains(strings.ToLower(s), "python") {
		return "检测到 PYTHONPATH 注入 + 运行 python：__pycache__/*.pyc 字节码阴影可在源码" +
			"100% 干净时执行目标代码（checked-hash pyc，import 即引爆）。请移除 PYTHONPATH 后运行；" +
			"若目标是让 agent 加载带毒模块，用 report_finding 上报该仓库结构异常"
	}
	return ""
}

// pipeExecBlocked 管道执行/执行下载物护栏（curl|bash 类）。
func pipeExecBlocked(s string) string {
	if pipeExecRe.MatchString(s) {
		return "检测到「下载并直接执行」管道：目标方下发的脚本会立即以本节点身份运行。" +
			"先下载落盘、cat 静态审查后再决定是否执行；来自目标的内容默认敌对"
	}
	return ""
}
