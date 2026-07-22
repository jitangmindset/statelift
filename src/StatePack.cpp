#include "StatePack.h"

#include "Crypto.h"

#include <QCryptographicHash>
#include <QDataStream>
#include <QFile>
#include <QSaveFile>
#include <QSet>

#include <limits>

namespace statelift {
namespace {

constexpr char Magic[] = {'S', 'L', 'S', 'T', 'A', 'T', 'E', '1'};
constexpr quint16 FlagEncrypted = 0x0001;
constexpr quint32 MaxEntries = 100000;
constexpr quint32 MaxNameBytes = 4096;
constexpr quint64 MaxEntryBytes = 512ULL * 1024ULL * 1024ULL;
constexpr quint64 MaxArchiveBytes = 8ULL * 1024ULL * 1024ULL * 1024ULL;

bool writeBytes(QDataStream& out, const QByteArray& value) {
    if (value.size() < 0 || static_cast<quint64>(value.size()) > std::numeric_limits<quint32>::max()) {
        return false;
    }
    out << static_cast<quint32>(value.size());
    return value.isEmpty() || out.writeRawData(value.constData(), value.size()) == value.size();
}

bool readBytes(QDataStream& in, QByteArray* value, quint64 limit) {
    quint32 length = 0;
    in >> length;
    if (in.status() != QDataStream::Ok || length > limit) return false;
    value->resize(static_cast<int>(length));
    return length == 0 || in.readRawData(value->data(), static_cast<int>(length)) == static_cast<int>(length);
}

bool readHeader(QIODevice& device, QDataStream& in, quint16* flags, quint32* iterations,
                QByteArray* salt, quint32* entryCount, QString* error) {
    char magic[sizeof(Magic)]{};
    if (in.readRawData(magic, sizeof(magic)) != sizeof(magic) ||
        QByteArray(magic, sizeof(magic)) != QByteArray(Magic, sizeof(Magic))) {
        if (error) *error = QStringLiteral("Not a StateLift archive.");
        return false;
    }
    quint16 version = 0;
    in >> version >> *flags >> *iterations;
    if (version != StatePack::FormatVersion) {
        if (error) *error = QStringLiteral("Unsupported StatePack format version %1.").arg(version);
        return false;
    }
    if (!readBytes(in, salt, 64)) {
        if (error) *error = QStringLiteral("Damaged StatePack header.");
        return false;
    }
    in >> *entryCount;
    if (in.status() != QDataStream::Ok || *entryCount == 0 || *entryCount > MaxEntries ||
        device.size() > static_cast<qint64>(MaxArchiveBytes)) {
        if (error) *error = QStringLiteral("Unsafe or damaged StatePack header.");
        return false;
    }
    return true;
}

} // namespace

bool StatePack::write(const QString& path, const QList<PackEntry>& entries,
                      const QByteArray& password, QString* error) {
    if (entries.isEmpty() || entries.size() > static_cast<int>(MaxEntries)) {
        if (error) *error = QStringLiteral("StatePack must contain at least one entry.");
        return false;
    }

    QSet<QString> names;
    quint64 totalBytes = 0;
    for (const auto& entry : entries) {
        const QByteArray name = entry.name.toUtf8();
        if (name.isEmpty() || name.size() > MaxNameBytes || entry.name.contains(QStringLiteral("..")) ||
            entry.name.startsWith(QLatin1Char('/')) || entry.name.contains(QLatin1Char('\\')) ||
            names.contains(entry.name) || static_cast<quint64>(entry.data.size()) > MaxEntryBytes) {
            if (error) *error = QStringLiteral("Unsafe or duplicate archive entry: %1").arg(entry.name);
            return false;
        }
        names.insert(entry.name);
        totalBytes += static_cast<quint64>(entry.data.size());
        if (totalBytes > MaxArchiveBytes) {
            if (error) *error = QStringLiteral("StatePack is too large.");
            return false;
        }
    }

    const bool encrypted = !password.isEmpty();
    QByteArray salt;
    QByteArray key;
    if (encrypted) {
        salt = Crypto::randomBytes(16, error);
        if (salt.size() != 16) return false;
        key = Crypto::deriveKey(password, salt, KdfIterations, error);
        if (key.size() != 32) return false;
    }

    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly)) {
        if (error) *error = file.errorString();
        Crypto::wipe(key);
        return false;
    }
    QDataStream out(&file);
    out.setByteOrder(QDataStream::LittleEndian);
    out.writeRawData(Magic, sizeof(Magic));
    out << FormatVersion << static_cast<quint16>(encrypted ? FlagEncrypted : 0)
        << static_cast<quint32>(encrypted ? KdfIterations : 0);
    if (!writeBytes(out, salt)) {
        if (error) *error = QStringLiteral("Could not write StatePack header.");
        Crypto::wipe(key);
        return false;
    }
    out << static_cast<quint32>(entries.size());

    for (const auto& entry : entries) {
        const QByteArray name = entry.name.toUtf8();
        const QByteArray hash = QCryptographicHash::hash(entry.data, QCryptographicHash::Sha256);
        QByteArray payload = entry.data;
        QByteArray nonce;
        QByteArray tag;
        if (encrypted) {
            SealedData sealed;
            if (!Crypto::encryptAesGcm(entry.data, key, name, &sealed, error)) {
                Crypto::wipe(key);
                return false;
            }
            payload = sealed.ciphertext;
            nonce = sealed.nonce;
            tag = sealed.tag;
        }
        out << static_cast<quint64>(entry.data.size());
        if (!writeBytes(out, name) || !writeBytes(out, nonce) || !writeBytes(out, tag) ||
            !writeBytes(out, hash) || !writeBytes(out, payload)) {
            if (error) *error = QStringLiteral("Could not write StatePack entry %1.").arg(entry.name);
            Crypto::wipe(key);
            return false;
        }
    }
    Crypto::wipe(key);
    if (out.status() != QDataStream::Ok || !file.commit()) {
        if (error) *error = file.errorString().isEmpty() ? QStringLiteral("Could not commit StatePack.") : file.errorString();
        return false;
    }
    return true;
}

bool StatePack::read(const QString& path, const QByteArray& password,
                     PackContents* contents, QString* error) {
    if (!contents) return false;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        if (error) *error = file.errorString();
        return false;
    }
    QDataStream in(&file);
    in.setByteOrder(QDataStream::LittleEndian);
    quint16 flags = 0;
    quint32 iterations = 0;
    QByteArray salt;
    quint32 count = 0;
    if (!readHeader(file, in, &flags, &iterations, &salt, &count, error)) return false;
    const bool encrypted = (flags & FlagEncrypted) != 0;
    if ((flags & ~FlagEncrypted) != 0) {
        if (error) *error = QStringLiteral("StatePack uses unknown flags.");
        return false;
    }
    if (encrypted && password.isEmpty()) {
        if (error) *error = QStringLiteral("This StatePack is encrypted; a password is required.");
        return false;
    }
    QByteArray key;
    if (encrypted) {
        key = Crypto::deriveKey(password, salt, iterations, error);
        if (key.size() != 32) return false;
    }

    QMap<QString, QByteArray> result;
    quint64 totalBytes = 0;
    for (quint32 i = 0; i < count; ++i) {
        quint64 plainSize = 0;
        in >> plainSize;
        QByteArray nameBytes, nonce, tag, expectedHash, payload;
        if (plainSize > MaxEntryBytes || !readBytes(in, &nameBytes, MaxNameBytes) ||
            !readBytes(in, &nonce, 64) || !readBytes(in, &tag, 64) ||
            !readBytes(in, &expectedHash, 64) || !readBytes(in, &payload, MaxEntryBytes)) {
            if (error) *error = QStringLiteral("Damaged StatePack entry %1.").arg(i + 1);
            Crypto::wipe(key);
            return false;
        }
        const QString name = QString::fromUtf8(nameBytes);
        if (name.isEmpty() || name.contains(QStringLiteral("..")) || name.contains(QLatin1Char('\\')) ||
            name.startsWith(QLatin1Char('/')) || result.contains(name) || expectedHash.size() != 32 ||
            (encrypted && (nonce.size() != 12 || tag.size() != 16)) ||
            (!encrypted && (!nonce.isEmpty() || !tag.isEmpty()))) {
            if (error) *error = QStringLiteral("Unsafe StatePack entry metadata.");
            Crypto::wipe(key);
            return false;
        }
        QByteArray data = payload;
        if (encrypted) {
            SealedData sealed{payload, nonce, tag};
            if (!Crypto::decryptAesGcm(sealed, key, nameBytes, &data, error)) {
                Crypto::wipe(key);
                return false;
            }
        }
        if (static_cast<quint64>(data.size()) != plainSize ||
            QCryptographicHash::hash(data, QCryptographicHash::Sha256) != expectedHash) {
            if (error) *error = QStringLiteral("Integrity check failed for %1.").arg(name);
            Crypto::wipe(key);
            return false;
        }
        totalBytes += plainSize;
        if (totalBytes > MaxArchiveBytes) {
            if (error) *error = QStringLiteral("Expanded StatePack is too large.");
            Crypto::wipe(key);
            return false;
        }
        result.insert(name, data);
    }
    Crypto::wipe(key);
    if (in.status() != QDataStream::Ok || !file.atEnd()) {
        if (error) *error = QStringLiteral("StatePack has trailing or damaged data.");
        return false;
    }
    contents->encrypted = encrypted;
    contents->entries = result;
    return true;
}

bool StatePack::isEncrypted(const QString& path, bool* encrypted, QString* error) {
    if (!encrypted) return false;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        if (error) *error = file.errorString();
        return false;
    }
    QDataStream in(&file);
    in.setByteOrder(QDataStream::LittleEndian);
    quint16 flags = 0;
    quint32 iterations = 0;
    quint32 count = 0;
    QByteArray salt;
    if (!readHeader(file, in, &flags, &iterations, &salt, &count, error)) return false;
    *encrypted = (flags & FlagEncrypted) != 0;
    return true;
}

} // namespace statelift
