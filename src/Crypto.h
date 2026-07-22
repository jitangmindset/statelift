#pragma once

#include <QByteArray>
#include <QString>

namespace statelift {

struct SealedData {
    QByteArray ciphertext;
    QByteArray nonce;
    QByteArray tag;
};

class Crypto final {
public:
    static QByteArray randomBytes(int size, QString* error = nullptr);
    static QByteArray deriveKey(const QByteArray& password, const QByteArray& salt,
                                quint64 iterations, QString* error = nullptr);
    static bool encryptAesGcm(const QByteArray& plaintext, const QByteArray& key,
                              const QByteArray& aad, SealedData* output,
                              QString* error = nullptr);
    static bool decryptAesGcm(const SealedData& sealed, const QByteArray& key,
                              const QByteArray& aad, QByteArray* plaintext,
                              QString* error = nullptr);
    static void wipe(QByteArray& value);
};

} // namespace statelift
