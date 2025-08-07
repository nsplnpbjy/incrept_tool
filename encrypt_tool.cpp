#include <iostream>       // 包含标准输入输出库，用于打印信息和错误
#include <fstream>        // 包含文件流库，用于读写文件
#include <string>         // 包含字符串库，用于处理字符串
#include <vector>         // 包含向量库，用于动态数组存储文件内容
#include <openssl/evp.h>  // 包含OpenSSL加密库，提供AES加密功能
#include <openssl/rand.h> // 包含OpenSSL随机数生成库，用于生成初始化向量(IV)
#include <cstring>        // 包含C字符串处理函数，如memset和memcpy

// 处理加密/解密的核心函数，参数：输入文件、输出文件、密钥、是否加密
bool processFile(const std::string &inputFile, const std::string &outputFile, const std::string &key, bool encrypt)
{
    // 初始化OpenSSL的加密算法
    OpenSSL_add_all_algorithms();

    // 声明AES-256密钥数组（32字节 = 256位）
    unsigned char aesKey[32];
    // 声明初始化向量(IV)数组，长度为OpenSSL支持的最大IV长度（AES-CBC通常16字节）
    unsigned char iv[EVP_MAX_IV_LENGTH];
    // 清空密钥数组，防止未初始化数据干扰
    std::memset(aesKey, 0, sizeof(aesKey));
    // 将用户提供的密钥复制到aesKey，最多复制32字节（若密钥短于32字节，剩余填充0）
    std::memcpy(aesKey, key.c_str(), std::min(key.length(), sizeof(aesKey)));

    // 打开输入文件，以二进制模式读取
    std::ifstream inFile(inputFile, std::ios::binary);
    // 检查输入文件是否成功打开
    if (!inFile)
    {
        // 打印错误信息到标准错误流
        std::cerr << "Error: Cannot open input file: " << inputFile << std::endl;
        return false; // 返回失败
    }

    // 声明输出文件流
    std::ofstream outFile;
    // 如果是加密模式
    if (encrypt)
    {
        // 使用OpenSSL生成随机IV（初始化向量，增强加密安全性）
        if (!RAND_bytes(iv, EVP_MAX_IV_LENGTH))
        {
            std::cerr << "Error: Failed to generate IV" << std::endl;
            inFile.close(); // 关闭输入文件
            return false;   // 返回失败
        }
        // 打开输出文件，以二进制模式写入
        outFile.open(outputFile, std::ios::binary);
        // 检查输出文件是否成功打开
        if (!outFile)
        {
            std::cerr << "Error: Cannot open output file: " << outputFile << std::endl;
            inFile.close(); // 关闭输入文件
            return false;   // 返回失败
        }
        // 将IV写入输出文件开头（解密时需要读取）
        outFile.write(reinterpret_cast<char *>(iv), EVP_MAX_IV_LENGTH);
    }
    else
    { // 解密模式
        // 从输入文件读取IV（加密时存储在文件开头）
        inFile.read(reinterpret_cast<char *>(iv), EVP_MAX_IV_LENGTH);
        // 检查是否成功读取IV（应为EVP_MAX_IV_LENGTH字节）
        if (inFile.gcount() != EVP_MAX_IV_LENGTH)
        {
            std::cerr << "Error: Invalid input file or missing IV" << std::endl;
            inFile.close(); // 关闭输入文件
            return false;   // 返回失败
        }
        // 打开输出文件，以二进制模式写入
        outFile.open(outputFile, std::ios::binary);
        // 检查输出文件是否成功打开
        if (!outFile)
        {
            std::cerr << "Error: Cannot open output file: " << outputFile << std::endl;
            inFile.close(); // 关闭输入文件
            return false;   // 返回失败
        }
    }

    // 创建OpenSSL加密/解密上下文
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    // 检查上下文是否成功创建
    if (!ctx)
    {
        std::cerr << "Error: Failed to create cipher context" << std::endl;
        inFile.close();  // 关闭输入文件
        outFile.close(); // 关闭输出文件
        return false;    // 返回失败
    }

    // 根据模式（加密/解密）初始化上下文
    if (encrypt)
    {
        // 初始化加密，使用AES-256-CBC算法，密钥和IV
        EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, aesKey, iv);
    }
    else
    {
        // 初始化解密，使用AES-256-CBC算法，密钥和IV
        EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, aesKey, iv);
    }

    // 输入缓冲区，16KB大小，用于分块读取文件
    std::vector<char> inBuffer(16384);
    // 输出缓冲区，略大于输入缓冲区以容纳加密填充
    std::vector<char> outBuffer(16384 + EVP_MAX_BLOCK_LENGTH);
    // 存储加密/解密后的数据长度
    int outLen;

    // 循环读取输入文件
    while (inFile)
    {
        // 读取一块数据到inBuffer
        inFile.read(inBuffer.data(), inBuffer.size());
        // 获取实际读取的字节数
        std::streamsize bytesRead = inFile.gcount();
        // 如果没有读取到数据，退出循环
        if (bytesRead <= 0)
            break;

        // 根据模式执行加密或解密
        if (encrypt)
        {
            // 加密inBuffer中的数据，输出到outBuffer，outLen记录输出长度
            if (!EVP_EncryptUpdate(ctx, reinterpret_cast<unsigned char *>(outBuffer.data()), &outLen,
                                   reinterpret_cast<unsigned char *>(inBuffer.data()), bytesRead))
            {
                std::cerr << "Error: Encryption failed" << std::endl;
                EVP_CIPHER_CTX_free(ctx); // 释放上下文
                inFile.close();           // 关闭输入文件
                outFile.close();          // 关闭输出文件
                return false;             // 返回失败
            }
        }
        else
        {
            // 解密inBuffer中的数据，输出到outBuffer，outLen记录输出长度
            if (!EVP_DecryptUpdate(ctx, reinterpret_cast<unsigned char *>(outBuffer.data()), &outLen,
                                   reinterpret_cast<unsigned char *>(inBuffer.data()), bytesRead))
            {
                std::cerr << "Error: Decryption failed" << std::endl;
                EVP_CIPHER_CTX_free(ctx); // 释放上下文
                inFile.close();           // 关闭输入文件
                outFile.close();          // 关闭输出文件
                return false;             // 返回失败
            }
        }
        // 将加密/解密后的数据写入输出文件
        outFile.write(outBuffer.data(), outLen);
    }

    // 完成加密/解密，处理最后一块数据（包括填充）
    if (encrypt)
    {
        // 完成加密，输出最后一块数据
        if (!EVP_EncryptFinal_ex(ctx, reinterpret_cast<unsigned char *>(outBuffer.data()), &outLen))
        {
            std::cerr << "Error: Final encryption failed" << std::endl;
            EVP_CIPHER_CTX_free(ctx); // 释放上下文
            inFile.close();           // 关闭输入文件
            outFile.close();          // 关闭输出文件
            return false;             // 返回失败
        }
    }
    else
    {
        // 完成解密，输出最后一块数据
        if (!EVP_DecryptFinal_ex(ctx, reinterpret_cast<unsigned char *>(outBuffer.data()), &outLen))
        {
            std::cerr << "Error: Final decryption failed" << std::endl;
            EVP_CIPHER_CTX_free(ctx); // 释放上下文
            inFile.close();           // 关闭输入文件
            outFile.close();          // 关闭输出文件
            return false;             // 返回失败
        }
    }
    // 写入最后一块数据
    outFile.write(outBuffer.data(), outLen);

    // 清理资源
    EVP_CIPHER_CTX_free(ctx); // 释放加密/解密上下文
    inFile.close();           // 关闭输入文件
    outFile.close();          // 关闭输出文件

    // 打印操作完成信息
    std::cout << (encrypt ? "Encryption" : "Decryption") << " completed: " << outputFile << std::endl;
    return true; // 返回成功
}

// 主函数，程序入口
int main(int argc, char *argv[])
{
    // 检查命令行参数数量（需要5个：程序名、模式、输入文件、输出文件、密钥）
    if (argc != 5)
    {
        std::cerr << "Usage: " << argv[0] << " <encrypt/decrypt> <input_file> <output_file> <key>" << std::endl;
        return 1; // 返回错误码
    }

    // 获取命令行参数
    std::string mode = argv[1];       // 模式：encrypt或decrypt
    std::string inputFile = argv[2];  // 输入文件名
    std::string outputFile = argv[3]; // 输出文件名
    std::string key = argv[4];        // 加密/解密密钥

    // 检查密钥是否为空
    if (key.empty())
    {
        std::cerr << "Error: Key cannot be empty" << std::endl;
        return 1; // 返回错误码
    }

    // 根据模式调用processFile函数
    if (mode == "encrypt")
    {
        // 执行加密
        if (!processFile(inputFile, outputFile, key, true))
        {
            return 1; // 加密失败，返回错误码
        }
    }
    else if (mode == "decrypt")
    {
        // 执行解密
        if (!processFile(inputFile, outputFile, key, false))
        {
            return 1; // 解密失败，返回错误码
        }
    }
    else
    {
        // 模式无效
        std::cerr << "Error: Mode must be 'encrypt' or 'decrypt'" << std::endl;
        return 1; // 返回错误码
    }

    return 0; // 程序成功执行
}