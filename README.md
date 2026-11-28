# 国密算法 C 语言实现 | Guomi Cryptographic Algorithms in C (SM2, SM3, SM4)

国密 SM2、SM3 和 SM4 密码算法的 C 语言实现、测试验证及实验报告。C implementations, test verification, and laboratory reports for Chinese national cryptographic standards SM2, SM3, and SM4.

## 项目结构 | Repository Structure

- `sm2/` — SM2 算法实现文件（SM2 implementation files）
- `sm3/` — SM3 算法实现（`sm3.c`）与实验报告（SM3 implementation and lab report）
- `sm4/` — SM4 算法实现（`main.c`）与实验报告（SM4 implementation and lab report）

## 编译与运行 | Build & Run

### SM3
```bash
gcc sm3/sm3.c -o sm3_test
./sm3_test
