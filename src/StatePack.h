#pragma once

#include <QByteArray>
#include <QList>
#include <QMap>
#include <QString>

namespace statelift {

struct PackEntry {
    QString name;
    QByteArray data;
};

struct PackContents {
    bool encrypted = false;
    QMap<QString, QByteArray> entries;
};

class StatePack final {
public:
    static constexpr quint16 FormatVersion = 1;
    static constexpr quint32 KdfIterations = 600000;

    static bool write(const QString& path, const QList<PackEntry>& entries,
                      const QByteArray& password, QString* error = nullptr);
    static bool read(const QString& path, const QByteArray& password,
                     PackContents* contents, QString* error = nullptr);
    static bool isEncrypted(const QString& path, bool* encrypted,
                            QString* error = nullptr);
};

} // namespace statelift
