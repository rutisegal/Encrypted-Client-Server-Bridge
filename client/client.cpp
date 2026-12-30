#define _CRT_SECURE_NO_WARNINGS
#define NOMINMAX

#include <iostream>
#include <fstream>
#include <string>
#include <sstream>
#include <vector>
#include <iomanip>
#include <algorithm>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <exception>

#include "json.hpp" // nlohmann/json library
#include "RSAWrapper.h"
#include "Base64Wrapper.h"
#include "AESWrapper.h"

#pragma comment(lib, "ws2_32.lib")

using json = nlohmann::json;

namespace std { inline bool uncaught_exception() { return std::uncaught_exceptions() > 0; } }

#define UNSIGNED(n) (n & 0xffffffff)

// Protocol and buffer constants
constexpr uint8_t PROTOCOL_VERSION = 3;
constexpr size_t CLIENT_ID_SIZE = 16;
constexpr size_t MAX_NAME_SIZE = 255;
constexpr size_t PUBLIC_KEY_SIZE = 160;
constexpr size_t AES_KEY_SIZE = 32;
constexpr size_t FILE_NAME_SIZE = 255;
constexpr int MAX_SEND_ATTEMPTS = 4;
constexpr int HEX_BYTE_STRING_LENGTH = 33; // 16 bytes * 2 hex chars + null terminator
constexpr size_t CHUNK_SIZE = 2048;

// Request Codes
constexpr uint16_t CODE_REGISTER = 825;
constexpr uint16_t CODE_SEND_PUB_KEY = 826;
constexpr uint16_t CODE_RECONNECT = 827;
constexpr uint16_t CODE_SEND_FILE = 828;
constexpr uint16_t CODE_CRC_OK = 900;
constexpr uint16_t CODE_CRC_RETRY = 901;
constexpr uint16_t CODE_CRC_ABORT = 902;

// Response Codes
constexpr uint16_t RES_REGISTER_SUCCESS = 1600;
constexpr uint16_t RES_REGISTER_FAILED = 1601;
constexpr uint16_t RES_PUB_KEY_RECEIVED = 1602;
constexpr uint16_t RES_FILE_RECEIVED_CRC = 1603;
constexpr uint16_t RES_MESSAGE_ACK = 1604;
constexpr uint16_t RES_RECONNECT_SUCCESS = 1605;
constexpr uint16_t RES_RECONNECT_REJECTED = 1606;
constexpr uint16_t RES_GENERAL_ERROR = 1607;

// Standard CRC lookup table matching POSIX cksum
static uint_fast32_t const crctab[8][256] = {
{
  0x00000000, 0x04c11db7, 0x09823b6e, 0x0d4326d9, 0x130476dc, 0x17c56b6b, 0x1a864db2, 0x1e475005,
  0x2608edb8, 0x22c9f00f, 0x2f8ad6d6, 0x2b4bcb61, 0x350c9b64, 0x31cd86d3, 0x3c8ea00a, 0x384fbdbd,
  0x4c11db70, 0x48d0c6c7, 0x4593e01e, 0x4152fda9, 0x5f15adac, 0x5bd4b01b, 0x569796c2, 0x52568b75,
  0x6a1936c8, 0x6ed82b7f, 0x639b0da6, 0x675a1011, 0x791d4014, 0x7ddc5da3, 0x709f7b7a, 0x745e66cd,
  0x9823b6e0, 0x9ce2ab57, 0x91a18d8e, 0x95609039, 0x8b27c03c, 0x8fe6dd8b, 0x82a5fb52, 0x8664e6e5,
  0xbe2b5b58, 0xbaea46ef, 0xb7a96036, 0xb3687d81, 0xad2f2d84, 0xa9ee3033, 0xa4ad16ea, 0xa06c0b5d,
  0xd4326d90, 0xd0f37027, 0xddb056fe, 0xd9714b49, 0xc7361b4c, 0xc3f706fb, 0xceb42022, 0xca753d95,
  0xf23a8028, 0xf6fb9d9f, 0xfbb8bb46, 0xff79a6f1, 0xe13ef6f4, 0xe5ffeb43, 0xe8bccd9a, 0xec7dd02d,
  0x34867077, 0x30476dc0, 0x3d044b19, 0x39c556ae, 0x278206ab, 0x23431b1c, 0x2e003dc5, 0x2ac12072,
  0x128e9dcf, 0x164f8078, 0x1b0ca6a1, 0x1fcdbb16, 0x018aeb13, 0x054bf6a4, 0x0808d07d, 0x0cc9cdca,
  0x7897ab07, 0x7c56b6b0, 0x71159069, 0x75d48dde, 0x6b93dddb, 0x6f52c06c, 0x6211e6b5, 0x66d0fb02,
  0x5e9f46bf, 0x5a5e5b08, 0x571d7dd1, 0x53dc6066, 0x4d9b3063, 0x495a2dd4, 0x44190b0d, 0x40d816ba,
  0xaca5c697, 0xa864db20, 0xa527fdf9, 0xa1e6e04e, 0xbfa1b04b, 0xbb60adfc, 0xb6238b25, 0xb2e29692,
  0x8aad2b2f, 0x8e6c3698, 0x832f1041, 0x87ee0df6, 0x99a95df3, 0x9d684044, 0x902b669d, 0x94ea7b2a,
  0xe0b41de7, 0xe4750050, 0xe9362689, 0xedf73b3e, 0xf3b06b3b, 0xf771768c, 0xfa325055, 0xfef34de2,
  0xc6bcf05f, 0xc27dede8, 0xcf3ecb31, 0xcbffd686, 0xd5b88683, 0xd1799b34, 0xdc3abded, 0xd8fba05a,
  0x690ce0ee, 0x6dcdfd59, 0x608edb80, 0x644fc637, 0x7a089632, 0x7ec98b85, 0x738aad5c, 0x774bb0eb,
  0x4f040d56, 0x4bc510e1, 0x46863638, 0x42472b8f, 0x5c007b8a, 0x58c1663d, 0x558240e4, 0x51435d53,
  0x251d3b9e, 0x21dc2629, 0x2c9f00f0, 0x285e1d47, 0x36194d42, 0x32d850f5, 0x3f9b762c, 0x3b5a6b9b,
  0x0315d626, 0x07d4cb91, 0x0a97ed48, 0x0e56f0ff, 0x1011a0fa, 0x14d0bd4d, 0x19939b94, 0x1d528623,
  0xf12f560e, 0xf5ee4bb9, 0xf8ad6d60, 0xfc6c70d7, 0xe22b20d2, 0xe6ea3d65, 0xeba91bbc, 0xef68060b,
  0xd727bbb6, 0xd3e6a601, 0xdea580d8, 0xda649d6f, 0xc423cd6a, 0xc0e2d0dd, 0xcda1f604, 0xc960ebb3,
  0xbd3e8d7e, 0xb9ff90c9, 0xb4bcb610, 0xb07daba7, 0xae3afba2, 0xaafbe615, 0xa7b8c0cc, 0xa379dd7b,
  0x9b3660c6, 0x9ff77d71, 0x92b45ba8, 0x9675461f, 0x8832161a, 0x8cf30bad, 0x81b02d74, 0x857130c3,
  0x5d8a9099, 0x594b8d2e, 0x5408abf7, 0x50c9b640, 0x4e8ee645, 0x4a4ffbf2, 0x470cdd2b, 0x43cdc09c,
  0x7b827d21, 0x7f436096, 0x7200464f, 0x76c15bf8, 0x68860bfd, 0x6c47164a, 0x61043093, 0x65c52d24,
  0x119b4be9, 0x155a565e, 0x18197087, 0x1cd86d30, 0x029f3d35, 0x065e2082, 0x0b1d065b, 0x0fdc1bec,
  0x3793a651, 0x3352bbe6, 0x3e119d3f, 0x3ad08088, 0x2497d08d, 0x2056cd3a, 0x2d15ebe3, 0x29d4f654,
  0xc5a92679, 0xc1683bce, 0xcc2b1d17, 0xc8ea00a0, 0xd6ad50a5, 0xd26c4d12, 0xdf2f6bcb, 0xdbee767c,
  0xe3a1cbc1, 0xe760d676, 0xea23f0af, 0xeee2ed18, 0xf0a5bd1d, 0xf464a0aa, 0xf9278673, 0xfde69bc4,
  0x89b8fd09, 0x8d79e0be, 0x803ac667, 0x84fbdbd0, 0x9abc8bd5, 0x9e7d9662, 0x933eb0bb, 0x97ffad0c,
  0xafb010b1, 0xab710d06, 0xa6322bdf, 0xa2f33668, 0xbcb4666d, 0xb8757bda, 0xb5365d03, 0xb1f740b4
}
};

// Packed binary structures for network protocol headers
#pragma pack(push, 1)
struct RequestHeader {
    char clientId[CLIENT_ID_SIZE];
    uint8_t version;
    uint16_t code;
    uint32_t payloadSize;
};

struct ResponseHeader {
    uint8_t version;
    uint16_t code;
    uint32_t payloadSize;
};
#pragma pack(pop)

class DefensiveClient {
private:
    std::string serverIp;
    int serverPort;
    std::string clientName;
    std::vector<std::string> filePaths;
    SOCKET clientSocket;

    // Calculate memory CRC checksum for file verification
    uint32_t memcrc(const char* b, size_t n) {
        uint32_t c = 0;
        uint32_t s = 0;
        uint32_t tabidx;
        size_t original_n = n;

        for (size_t i = 0; i < original_n; i++) {
            tabidx = (s >> 24) ^ (unsigned char)b[i];
            s = UNSIGNED((s << 8)) ^ crctab[0][tabidx];
        }

        while (n) {
            c = n & 0xFF;
            n = n >> 8;
            tabidx = (s >> 24) ^ c;
            s = UNSIGNED(s << 8) ^ crctab[0][tabidx & 0xFF];
        }
        return UNSIGNED(~s);
    }

    // Check if a file exists on disk
    bool fileExists(const std::string& filename) {
        std::ifstream file(filename);
        return file.good();
    }

    // Convert hexadecimal string to byte vector
    std::vector<char> hexToBytes(const std::string& hex) {
        std::vector<char> bytes;
        for (size_t i = 0; i < hex.length(); i += 2) {
            std::string byteString = hex.substr(i, 2);
            char byte = (char)strtol(byteString.c_str(), nullptr, 16);
            bytes.push_back(byte);
        }
        return bytes;
    }

    // Load configuration settings from transfer.json
    bool loadConfiguration() {
        std::ifstream transferFile("transfer.json");
        if (!transferFile.is_open()) {
            std::cerr << "Error: Could not open transfer.json" << std::endl;
            return false;
        }

        std::stringstream buffer;
        buffer << transferFile.rdbuf();
        std::string rawContent = buffer.str();
        transferFile.close();

        std::string sanitizedContent;
        sanitizedContent.reserve(rawContent.size());

        for (size_t i = 0; i < rawContent.size(); ++i) {
            if (rawContent[i] == '\\') {
                if (i + 1 < rawContent.size()) {
                    char next = rawContent[i + 1];
                    if (next != '"' && next != '\\' && next != '/' &&
                        next != 'b' && next != 'f' && next != 'n' &&
                        next != 'r' && next != 'u') {
                        sanitizedContent += "\\\\";
                        continue;
                    }
                }
            }
            sanitizedContent += rawContent[i];
        }

        try {
            json j = json::parse(sanitizedContent);

            if (j.contains("server")) {
                serverIp = j["server"].value("ip", "");
                serverPort = j["server"].value("port", 0);
                clientName = j["server"].value("client", "");
            }
            else {
                serverIp = j.value("ip", "");
                serverPort = j.value("port", 0);
                clientName = j.value("client", "");
            }

            if (j.contains("files") && j["files"].is_array()) {
                for (const auto& fileItem : j["files"]) {
                    filePaths.push_back(fileItem.get<std::string>());
                }
            }

            return !serverIp.empty() && serverPort != 0 && !clientName.empty() && !filePaths.empty();
        }
        catch (const std::exception& e) {
            std::cerr << "Error parsing transfer.json: " << e.what() << std::endl;
            return false;
        }
    }

    // Send all bytes across the socket stream
    bool sendAll(const char* data, int length) {
        int totalSent = 0;
        while (totalSent < length) {
            int sent = send(clientSocket, data + totalSent, length - totalSent, 0);
            if (sent == SOCKET_ERROR) return false;
            totalSent += sent;
        }
        return true;
    }

    // Receive specified number of bytes from the socket stream
    bool receiveAll(char* buffer, int length) {
        int totalReceived = 0;
        while (totalReceived < length) {
            int received = recv(clientSocket, buffer + totalReceived, length - totalReceived, 0);
            if (received <= 0) return false;
            totalReceived += received;
        }
        return true;
    }

    // Perform network transaction with retry capability
    bool transactWithServer(const std::vector<char>& requestPacket, ResponseHeader& outResHdr, std::vector<char>& outPayload, bool exitOnFatal = true) {
        int attempts = 0;
        const int MAX_TOTAL_ATTEMPTS = 4;

        while (attempts < MAX_TOTAL_ATTEMPTS) {
            if (sendAll(requestPacket.data(), (int)requestPacket.size())) {
                if (receiveAll(reinterpret_cast<char*>(&outResHdr), sizeof(ResponseHeader))) {
                    if (outResHdr.code == RES_GENERAL_ERROR) {
                        std::cout << "server responded with an error" << std::endl;
                        attempts++;
                        continue;
                    }

                    outPayload.resize(outResHdr.payloadSize);
                    if (outResHdr.payloadSize > 0) {
                        if (!receiveAll(outPayload.data(), outResHdr.payloadSize)) {
                            std::cout << "server responded with an error" << std::endl;
                            attempts++;
                            continue;
                        }
                    }
                    return true;
                }
            }

            std::cout << "server responded with an error" << std::endl;
            attempts++;
        }

        if (exitOnFatal) {
            std::cerr << "Fatal: Failed to communicate with server after 3 retries." << std::endl;
        }
        return false;
    }

    // Read client information from local me.info file
    bool readMeInfo(std::string& name, std::vector<char>& clientId, std::string& privateKeyStr) {
        std::ifstream meFile("me.info");
        if (!meFile.is_open()) return false;

        std::string hexId;
        std::string b64Key;

        if (!std::getline(meFile, name) || !std::getline(meFile, hexId)) {
            meFile.close();
            return false;
        }

        std::string line;
        while (std::getline(meFile, line)) {
            b64Key += line;
        }
        meFile.close();

        if (b64Key.empty()) return false;

        clientId = hexToBytes(hexId);
        try {
            privateKeyStr = Base64Wrapper::decode(b64Key);
        }
        catch (...) {
            return false;
        }
        return true;
    }

    // Send CRC status report to the server
    void sendCrcReport(uint16_t code, const std::string& baseFileName, const std::vector<char>& clientId) {
        RequestHeader confirmHdr{};
        std::memcpy(confirmHdr.clientId, clientId.data(), CLIENT_ID_SIZE);
        confirmHdr.version = PROTOCOL_VERSION;
        confirmHdr.code = code;
        confirmHdr.payloadSize = MAX_NAME_SIZE;

        std::vector<char> confirmPacket;
        const char* confHdrPtr = reinterpret_cast<const char*>(&confirmHdr);
        confirmPacket.insert(confirmPacket.end(), confHdrPtr, confHdrPtr + sizeof(RequestHeader));

        std::vector<char> fileNameBuffer(MAX_NAME_SIZE, 0);
        std::strncpy(fileNameBuffer.data(), baseFileName.c_str(), MAX_NAME_SIZE - 1);
        confirmPacket.insert(confirmPacket.end(), fileNameBuffer.begin(), fileNameBuffer.end());

        if (code == CODE_CRC_RETRY) {
            sendAll(confirmPacket.data(), (int)confirmPacket.size());
        }
        else {
            ResponseHeader ackHdr{};
            std::vector<char> ackPayload;
            transactWithServer(confirmPacket, ackHdr, ackPayload, false);
        }
    }

    // Handle initial client registration and key exchange flow
    void handleRegistration(std::vector<char>& outClientId, std::string& outAesKey) {
        std::cout << "Starting Registration Flow (Code 825)..." << std::endl;

        RequestHeader reqHdr{};
        std::memset(reqHdr.clientId, 0, CLIENT_ID_SIZE);
        reqHdr.version = PROTOCOL_VERSION;
        reqHdr.code = CODE_REGISTER;
        reqHdr.payloadSize = MAX_NAME_SIZE;

        std::vector<char> requestPacket;
        const char* hdrPtr = reinterpret_cast<const char*>(&reqHdr);
        requestPacket.insert(requestPacket.end(), hdrPtr, hdrPtr + sizeof(RequestHeader));

        std::vector<char> nameBuffer(MAX_NAME_SIZE, 0);
        std::strncpy(nameBuffer.data(), clientName.c_str(), MAX_NAME_SIZE);
        requestPacket.insert(requestPacket.end(), nameBuffer.begin(), nameBuffer.end());

        ResponseHeader resHdr{};
        std::vector<char> resPayload;
        if (!transactWithServer(requestPacket, resHdr, resPayload, true)) return;

        if (resHdr.code == RES_REGISTER_FAILED) {
            std::cerr << "Server responded: Registration failed (User already exists)." << std::endl;
            return;
        }
        else if (resHdr.code != RES_REGISTER_SUCCESS) {
            std::cerr << "Fatal: Server responded with error code: " << resHdr.code << std::endl;
            return;
        }

        outClientId.assign(resPayload.begin(), resPayload.begin() + CLIENT_ID_SIZE);
        std::cout << "Registration step 1 successful! Client ID received." << std::endl;

        RSAPrivateWrapper rsa;
        std::string publicKeyStr = rsa.getPublicKey();
        std::string privateKeyStr = rsa.getPrivateKey();

        std::ofstream privFile("priv.key", std::ios::binary);
        privFile.write(privateKeyStr.data(), privateKeyStr.size());
        privFile.close();

        RequestHeader pubKeyHdr{};
        std::memcpy(pubKeyHdr.clientId, outClientId.data(), CLIENT_ID_SIZE);
        pubKeyHdr.version = PROTOCOL_VERSION;
        pubKeyHdr.code = CODE_SEND_PUB_KEY;
        pubKeyHdr.payloadSize = MAX_NAME_SIZE + PUBLIC_KEY_SIZE;

        std::vector<char> pubKeyPacket;
        const char* pubHdrPtr = reinterpret_cast<const char*>(&pubKeyHdr);
        pubKeyPacket.insert(pubKeyPacket.end(), pubHdrPtr, pubHdrPtr + sizeof(RequestHeader));
        pubKeyPacket.insert(pubKeyPacket.end(), nameBuffer.begin(), nameBuffer.end());

        std::vector<char> pubKeyBuffer(PUBLIC_KEY_SIZE, 0);
        std::memcpy(pubKeyBuffer.data(), publicKeyStr.data(), (std::min)(publicKeyStr.size(), PUBLIC_KEY_SIZE));
        pubKeyPacket.insert(pubKeyPacket.end(), pubKeyBuffer.begin(), pubKeyBuffer.end());

        std::cout << "Sending Public Key (Code 826)..." << std::endl;

        if (!transactWithServer(pubKeyPacket, resHdr, resPayload, true)) return;
        std::vector<char> encAesKey(resPayload.begin() + CLIENT_ID_SIZE, resPayload.end());

        try {
            outAesKey = rsa.decrypt(std::string(encAesKey.begin(), encAesKey.end()));
        }
        catch (const std::exception& e) {
            std::cerr << "AES decryption error: " << e.what() << std::endl;
            return;
        }

        std::cout << "AES key successfully received and decrypted!" << std::endl;

        std::ofstream meFile("me.info");
        meFile << clientName << "\n";
        char hexBuffer[HEX_BYTE_STRING_LENGTH] = { 0 };
        for (size_t i = 0; i < CLIENT_ID_SIZE; ++i) {
            sprintf_s(hexBuffer + (i * 2), HEX_BYTE_STRING_LENGTH - (i * 2), "%02x", (unsigned char)outClientId[i]);
        }
        meFile << hexBuffer << "\n";

        std::string encodedKey = Base64Wrapper::encode(privateKeyStr);
        encodedKey.erase(std::remove(encodedKey.begin(), encodedKey.end(), '\n'), encodedKey.end());
        encodedKey.erase(std::remove(encodedKey.begin(), encodedKey.end(), '\r'), encodedKey.end());
        meFile << encodedKey << "\n";
        meFile.close();

        std::cout << "me.info created successfully." << std::endl;
    }

    // Handle client reconnection/login using existing credentials
    bool handleLogin(const std::vector<char>& clientId, const std::string& privateKeyStr, std::string& outAesKey) {
        std::cout << "Starting Login Flow (Code 827)..." << std::endl;

        RequestHeader reqHdr{};
        std::memcpy(reqHdr.clientId, clientId.data(), CLIENT_ID_SIZE);
        reqHdr.version = PROTOCOL_VERSION;
        reqHdr.code = CODE_RECONNECT;
        reqHdr.payloadSize = MAX_NAME_SIZE;

        std::vector<char> packet;
        const char* hdrPtr = reinterpret_cast<const char*>(&reqHdr);
        packet.insert(packet.end(), hdrPtr, hdrPtr + sizeof(RequestHeader));

        std::vector<char> nameBuffer(MAX_NAME_SIZE, 0);
        std::strncpy(nameBuffer.data(), clientName.c_str(), MAX_NAME_SIZE);
        packet.insert(packet.end(), nameBuffer.begin(), nameBuffer.end());

        ResponseHeader resHdr{};
        std::vector<char> resPayload;

        if (!transactWithServer(packet, resHdr, resPayload, false)) return false;

        if (resHdr.code == RES_RECONNECT_REJECTED) {
            std::cerr << "Login rejected by server (Code 1606)." << std::endl;
            return false;
        }
        else if (resHdr.code != RES_RECONNECT_SUCCESS) {
            std::cerr << "Login failed with code: " << resHdr.code << std::endl;
            return false;
        }

        std::vector<char> encAesKey(resPayload.begin() + CLIENT_ID_SIZE, resPayload.end());

        try {
            RSAPrivateWrapper rsa(privateKeyStr);
            outAesKey = rsa.decrypt(std::string(encAesKey.begin(), encAesKey.end()));
        }
        catch (const std::exception& e) {
            std::cerr << "Decryption failed during login: " << e.what() << std::endl;
            return false;
        }

        std::cout << "Login successful! New AES key decrypted." << std::endl;
        return true;
    }

    // Encrypt and send files in chunks with CRC verification
    void handleSendEncryptedFile(const std::string& aesKeyStr, const std::vector<char>& clientId, const std::string& currentFilePath) {
        if (aesKeyStr.empty() || clientId.size() != CLIENT_ID_SIZE) {
            std::cerr << "Invalid AES key or Client ID." << std::endl;
            return;
        }

        std::ifstream fileToSend(currentFilePath, std::ios::binary | std::ios::ate);
        if (!fileToSend.is_open()) {
            std::cerr << "Failed to open file specified in configuration: " << currentFilePath << std::endl;
            return;
        }

        std::streamsize fileSize = fileToSend.tellg();
        fileToSend.seekg(0, std::ios::beg);

        std::vector<char> rawBuffer(fileSize);
        if (!fileToSend.read(rawBuffer.data(), fileSize)) {
            std::cerr << "Failed to read file content: " << currentFilePath << std::endl;
            return;
        }
        fileToSend.close();

        uint32_t localCrc = memcrc(rawBuffer.data(), rawBuffer.size());

        size_t totalSize = rawBuffer.size();
        uint16_t totalPackets = (uint16_t)((totalSize + CHUNK_SIZE - 1) / CHUNK_SIZE);
        if (totalPackets == 0) totalPackets = 1;

        size_t lastSlash = currentFilePath.find_last_of("\\/");
        std::string baseFileName = (lastSlash == std::string::npos) ? currentFilePath : currentFilePath.substr(lastSlash + 1);

        int fileAttempts = 0;

        for (uint16_t packetNum = 1; packetNum <= totalPackets; ++packetNum) {
            size_t offset = (packetNum - 1) * CHUNK_SIZE;
            size_t currentChunkSize = (std::min)(CHUNK_SIZE, totalSize - offset);

            std::string encryptedContent;
            try {
                AESWrapper aes(reinterpret_cast<const unsigned char*>(aesKeyStr.data()), (unsigned int)aesKeyStr.size());
                encryptedContent = aes.encrypt(rawBuffer.data() + offset, static_cast<unsigned int>(currentChunkSize));
            }
            catch (const std::exception& e) {
                std::cerr << "AES encryption error: " << e.what() << std::endl;
                return;
            }

            uint32_t contentSize = (uint32_t)encryptedContent.size();
            uint32_t origSize = (uint32_t)currentChunkSize;

#pragma pack(push, 1)
            struct FilePayloadHeader {
                uint32_t contentSize;
                uint32_t origSize;
                uint16_t packetNum;
                uint16_t totalPackets;
                char fileName[MAX_NAME_SIZE];
            } filePayloadHdr;
#pragma pack(pop)

            std::memset(&filePayloadHdr, 0, sizeof(FilePayloadHeader));
            filePayloadHdr.contentSize = contentSize;
            filePayloadHdr.origSize = origSize;
            filePayloadHdr.packetNum = packetNum;
            filePayloadHdr.totalPackets = totalPackets;
            std::strncpy(filePayloadHdr.fileName, baseFileName.c_str(), MAX_NAME_SIZE - 1);

            RequestHeader reqHdr{};
            std::memcpy(reqHdr.clientId, clientId.data(), CLIENT_ID_SIZE);
            reqHdr.version = PROTOCOL_VERSION;
            reqHdr.code = CODE_SEND_FILE;
            reqHdr.payloadSize = (uint32_t)(sizeof(FilePayloadHeader) + contentSize);

            std::vector<char> packet;
            packet.reserve(sizeof(RequestHeader) + sizeof(FilePayloadHeader) + contentSize);

            const char* hdrPtr = reinterpret_cast<const char*>(&reqHdr);
            packet.insert(packet.end(), hdrPtr, hdrPtr + sizeof(RequestHeader));

            const char* fileHdrPtr = reinterpret_cast<const char*>(&filePayloadHdr);
            packet.insert(packet.end(), fileHdrPtr, fileHdrPtr + sizeof(FilePayloadHeader));
            packet.insert(packet.end(), encryptedContent.begin(), encryptedContent.end());

            std::cout << "Sending packet " << packetNum << "/" << totalPackets
                << " (Attempt " << (fileAttempts + 1) << ") for " << baseFileName << std::endl;

            ResponseHeader resHdr{};
            std::vector<char> resPayload;
            if (!transactWithServer(packet, resHdr, resPayload, true)) return;

            constexpr size_t expectedMinPayloadSize = CLIENT_ID_SIZE + sizeof(uint32_t) + MAX_NAME_SIZE + sizeof(uint32_t);
            if (resPayload.size() < expectedMinPayloadSize) {
                std::cerr << "Invalid server payload response size for file CRC." << std::endl;
                return;
            }

            constexpr size_t crcOffset = CLIENT_ID_SIZE + sizeof(uint32_t) + MAX_NAME_SIZE;
            uint32_t serverCrc = *reinterpret_cast<uint32_t*>(resPayload.data() + crcOffset);

            if (packetNum == totalPackets) {
                fileAttempts++;
                std::cout << "Local CRC: " << localCrc << " | Server CRC: " << serverCrc << std::endl;

                if (localCrc == serverCrc) {
                    sendCrcReport(CODE_CRC_OK, baseFileName, clientId);
                    std::cout << "CRC verification successful for " << baseFileName << "! Sent confirmation (Code 900) & received ACK (1604)." << std::endl;
                }
                else {
                    if (fileAttempts < MAX_SEND_ATTEMPTS) {
                        std::cout << "server responded with an error" << std::endl;
                        std::cerr << "CRC mismatch! Retrying file transfer (Code 901)..." << std::endl;
                        sendCrcReport(CODE_CRC_RETRY, baseFileName, clientId);
                        packetNum = 0;
                    }
                    else {
                        std::cerr << "Fatal: CRC mismatch after " << MAX_SEND_ATTEMPTS << " attempts! Sending abort (Code 902)..." << std::endl;
                        sendCrcReport(CODE_CRC_ABORT, baseFileName, clientId);
                        return;
                    }
                }
            }
        }
    }

public:
    DefensiveClient() : clientSocket(INVALID_SOCKET), serverPort(0) {}

    ~DefensiveClient() {
        if (clientSocket != INVALID_SOCKET) closesocket(clientSocket);
        WSACleanup();
    }

    void run() {
        if (!loadConfiguration()) return;

        WSADATA wsaData;
        if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) return;

        clientSocket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (clientSocket == INVALID_SOCKET) return;

        sockaddr_in serverAddr{};
        serverAddr.sin_family = AF_INET;
        serverAddr.sin_port = htons(serverPort);
        inet_pton(AF_INET, serverIp.c_str(), &serverAddr.sin_addr);

        if (connect(clientSocket, (struct sockaddr*)&serverAddr, sizeof(serverAddr)) == SOCKET_ERROR) {
            std::cerr << "Connection failed." << std::endl;
            return;
        }

        std::cout << "Connected to server." << std::endl;

        std::vector<char> clientId;
        std::string aesKey;

        if (fileExists("me.info")) {
            std::string savedName, privateKeyStr;
            if (readMeInfo(savedName, clientId, privateKeyStr)) {
                if (!handleLogin(clientId, privateKeyStr, aesKey)) {
                    std::cerr << "Login failed. Attempting fallback to registration..." << std::endl;
                    handleRegistration(clientId, aesKey);
                }
            }
            else {
                std::cerr << "me.info is corrupt or unreadable. Falling back to registration..." << std::endl;
                handleRegistration(clientId, aesKey);
            }
        }
        else {
            handleRegistration(clientId, aesKey);
        }

        if (!aesKey.empty() && !clientId.empty()) {
            for (const auto& path : filePaths) {
                handleSendEncryptedFile(aesKey, clientId, path);
            }
        }
        else {
            std::cerr << "Error: AES key or Client ID is missing. Cannot send files." << std::endl;
        }
    }
};

int main() {
    DefensiveClient client;
    client.run();
    return 0;
}