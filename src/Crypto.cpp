#include "Crypto.h"

#include <windows.h>
#include <bcrypt.h>

#include <limits>

namespace statelift {
namespace {

bool failed(NTSTATUS status, const QString& operation, QString* error) {
    if (status >= 0) {
        return false;
    }
    if (error) {
        *error = QStringLiteral("%1 failed (NTSTATUS 0x%2)")
                     .arg(operation)
                     .arg(static_cast<quint32>(status), 8, 16, QLatin1Char('0'));
    }
    return true;
}

class AlgorithmHandle final {
public:
    ~AlgorithmHandle() {
        if (handle) {
            BCryptCloseAlgorithmProvider(handle, 0);
        }
    }
    BCRYPT_ALG_HANDLE handle = nullptr;
};

} // namespace

QByteArray Crypto::randomBytes(int size, QString* error) {
    if (size <= 0) {
        return {};
    }
    QByteArray result(size, Qt::Uninitialized);
    const NTSTATUS status = BCryptGenRandom(
        nullptr, reinterpret_cast<PUCHAR>(result.data()), static_cast<ULONG>(result.size()),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (failed(status, QStringLiteral("BCryptGenRandom"), error)) {
        wipe(result);
        return {};
    }
    return result;
}

QByteArray Crypto::deriveKey(const QByteArray& password, const QByteArray& salt,
                             quint64 iterations, QString* error) {
    if (password.isEmpty() || salt.size() < 16 || iterations < 100000) {
        if (error) *error = QStringLiteral("Invalid password, salt, or KDF iteration count.");
        return {};
    }

    AlgorithmHandle sha;
    NTSTATUS status = BCryptOpenAlgorithmProvider(
        &sha.handle, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (failed(status, QStringLiteral("BCryptOpenAlgorithmProvider(SHA-256)"), error)) {
        return {};
    }

    QByteArray key(32, Qt::Uninitialized);
    status = BCryptDeriveKeyPBKDF2(
        sha.handle,
        reinterpret_cast<PUCHAR>(const_cast<char*>(password.constData())),
        static_cast<ULONG>(password.size()),
        reinterpret_cast<PUCHAR>(const_cast<char*>(salt.constData())),
        static_cast<ULONG>(salt.size()),
        static_cast<ULONGLONG>(iterations),
        reinterpret_cast<PUCHAR>(key.data()), static_cast<ULONG>(key.size()), 0);
    if (failed(status, QStringLiteral("BCryptDeriveKeyPBKDF2"), error)) {
        wipe(key);
        return {};
    }
    return key;
}

bool Crypto::encryptAesGcm(const QByteArray& plaintext, const QByteArray& key,
                           const QByteArray& aad, SealedData* output, QString* error) {
    if (!output || key.size() != 32 || plaintext.size() > std::numeric_limits<ULONG>::max()) {
        if (error) *error = QStringLiteral("Invalid AES-GCM input.");
        return false;
    }

    AlgorithmHandle aes;
    NTSTATUS status = BCryptOpenAlgorithmProvider(&aes.handle, BCRYPT_AES_ALGORITHM, nullptr, 0);
    if (failed(status, QStringLiteral("BCryptOpenAlgorithmProvider(AES)"), error)) return false;

    status = BCryptSetProperty(
        aes.handle, BCRYPT_CHAINING_MODE,
        reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
        static_cast<ULONG>(sizeof(BCRYPT_CHAIN_MODE_GCM)), 0);
    if (failed(status, QStringLiteral("BCryptSetProperty(GCM)"), error)) return false;

    ULONG objectLength = 0;
    ULONG copied = 0;
    status = BCryptGetProperty(aes.handle, BCRYPT_OBJECT_LENGTH,
                               reinterpret_cast<PUCHAR>(&objectLength), sizeof(objectLength),
                               &copied, 0);
    if (failed(status, QStringLiteral("BCryptGetProperty"), error)) return false;

    QByteArray keyObject(static_cast<int>(objectLength), Qt::Uninitialized);
    BCRYPT_KEY_HANDLE keyHandle = nullptr;
    status = BCryptGenerateSymmetricKey(
        aes.handle, &keyHandle, reinterpret_cast<PUCHAR>(keyObject.data()), objectLength,
        reinterpret_cast<PUCHAR>(const_cast<char*>(key.constData())),
        static_cast<ULONG>(key.size()), 0);
    if (failed(status, QStringLiteral("BCryptGenerateSymmetricKey"), error)) {
        wipe(keyObject);
        return false;
    }

    output->nonce = randomBytes(12, error);
    output->tag = QByteArray(16, Qt::Uninitialized);
    output->ciphertext = QByteArray(plaintext.size(), Qt::Uninitialized);
    if (output->nonce.size() != 12) {
        BCryptDestroyKey(keyHandle);
        wipe(keyObject);
        return false;
    }

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth;
    BCRYPT_INIT_AUTH_MODE_INFO(auth);
    auth.pbNonce = reinterpret_cast<PUCHAR>(output->nonce.data());
    auth.cbNonce = static_cast<ULONG>(output->nonce.size());
    auth.pbAuthData = reinterpret_cast<PUCHAR>(const_cast<char*>(aad.constData()));
    auth.cbAuthData = static_cast<ULONG>(aad.size());
    auth.pbTag = reinterpret_cast<PUCHAR>(output->tag.data());
    auth.cbTag = static_cast<ULONG>(output->tag.size());

    ULONG written = 0;
    status = BCryptEncrypt(
        keyHandle,
        reinterpret_cast<PUCHAR>(const_cast<char*>(plaintext.constData())),
        static_cast<ULONG>(plaintext.size()), &auth, nullptr, 0,
        reinterpret_cast<PUCHAR>(output->ciphertext.data()),
        static_cast<ULONG>(output->ciphertext.size()), &written, 0);
    BCryptDestroyKey(keyHandle);
    wipe(keyObject);
    if (failed(status, QStringLiteral("BCryptEncrypt"), error)) {
        wipe(output->ciphertext);
        return false;
    }
    output->ciphertext.resize(static_cast<int>(written));
    return true;
}

bool Crypto::decryptAesGcm(const SealedData& sealed, const QByteArray& key,
                           const QByteArray& aad, QByteArray* plaintext, QString* error) {
    if (!plaintext || key.size() != 32 || sealed.nonce.size() != 12 ||
        sealed.tag.size() != 16 || sealed.ciphertext.size() > std::numeric_limits<ULONG>::max()) {
        if (error) *error = QStringLiteral("Invalid AES-GCM input.");
        return false;
    }

    AlgorithmHandle aes;
    NTSTATUS status = BCryptOpenAlgorithmProvider(&aes.handle, BCRYPT_AES_ALGORITHM, nullptr, 0);
    if (failed(status, QStringLiteral("BCryptOpenAlgorithmProvider(AES)"), error)) return false;
    status = BCryptSetProperty(
        aes.handle, BCRYPT_CHAINING_MODE,
        reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
        static_cast<ULONG>(sizeof(BCRYPT_CHAIN_MODE_GCM)), 0);
    if (failed(status, QStringLiteral("BCryptSetProperty(GCM)"), error)) return false;

    ULONG objectLength = 0;
    ULONG copied = 0;
    status = BCryptGetProperty(aes.handle, BCRYPT_OBJECT_LENGTH,
                               reinterpret_cast<PUCHAR>(&objectLength), sizeof(objectLength),
                               &copied, 0);
    if (failed(status, QStringLiteral("BCryptGetProperty"), error)) return false;

    QByteArray keyObject(static_cast<int>(objectLength), Qt::Uninitialized);
    BCRYPT_KEY_HANDLE keyHandle = nullptr;
    status = BCryptGenerateSymmetricKey(
        aes.handle, &keyHandle, reinterpret_cast<PUCHAR>(keyObject.data()), objectLength,
        reinterpret_cast<PUCHAR>(const_cast<char*>(key.constData())),
        static_cast<ULONG>(key.size()), 0);
    if (failed(status, QStringLiteral("BCryptGenerateSymmetricKey"), error)) {
        wipe(keyObject);
        return false;
    }

    QByteArray result(sealed.ciphertext.size(), Qt::Uninitialized);
    QByteArray mutableNonce = sealed.nonce;
    QByteArray mutableTag = sealed.tag;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth;
    BCRYPT_INIT_AUTH_MODE_INFO(auth);
    auth.pbNonce = reinterpret_cast<PUCHAR>(mutableNonce.data());
    auth.cbNonce = static_cast<ULONG>(mutableNonce.size());
    auth.pbAuthData = reinterpret_cast<PUCHAR>(const_cast<char*>(aad.constData()));
    auth.cbAuthData = static_cast<ULONG>(aad.size());
    auth.pbTag = reinterpret_cast<PUCHAR>(mutableTag.data());
    auth.cbTag = static_cast<ULONG>(mutableTag.size());

    ULONG written = 0;
    status = BCryptDecrypt(
        keyHandle,
        reinterpret_cast<PUCHAR>(const_cast<char*>(sealed.ciphertext.constData())),
        static_cast<ULONG>(sealed.ciphertext.size()), &auth, nullptr, 0,
        reinterpret_cast<PUCHAR>(result.data()), static_cast<ULONG>(result.size()),
        &written, 0);
    BCryptDestroyKey(keyHandle);
    wipe(keyObject);
    wipe(mutableNonce);
    wipe(mutableTag);
    if (failed(status, QStringLiteral("Authentication failed: wrong password or damaged archive"), error)) {
        wipe(result);
        return false;
    }
    result.resize(static_cast<int>(written));
    *plaintext = result;
    return true;
}

void Crypto::wipe(QByteArray& value) {
    if (!value.isEmpty()) {
        SecureZeroMemory(value.data(), static_cast<SIZE_T>(value.size()));
        value.clear();
    }
}

} // namespace statelift
