加密参数：./file_encryptor encrypt（加密） input.txt（待加密文件） output.enc（加密后的文件） mysecretkey123（密钥）
解密参数：./file_encryptor decrypt（解密） output.enc（待解密文件） output.txt（解密后的文件） mysecretkey123（密钥）
编译时请链接ssl和crypto两个库  -lssl -lcrypto