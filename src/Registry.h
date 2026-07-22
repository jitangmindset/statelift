#pragma once

#include <QJsonObject>
#include <QList>
#include <QString>

namespace statelift {

struct InstalledApp {
    QString displayName;
    QString version;
    QString publisher;
};

class Registry final {
public:
    static QList<InstalledApp> installedApps(QString* error = nullptr);
    static bool exists(const QString& spec);
    static QJsonObject snapshot(const QString& spec, QString* error = nullptr);
    static bool apply(const QString& spec, const QJsonObject& snapshot,
                      QString* error = nullptr);
    static bool removeTree(const QString& spec, QString* error = nullptr);
};

} // namespace statelift
