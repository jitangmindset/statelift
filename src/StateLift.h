#pragma once

#include <QDateTime>
#include <QJsonArray>
#include <QJsonObject>
#include <QList>
#include <QString>
#include <QStringList>

namespace statelift {

struct PathContext {
    QString userProfile;
    QString appData;
    QString localAppData;
    QString programData;
    QString documents;
    QString stateHome;

    static PathContext system();
    static PathContext fixture(const QString& profileRoot, const QString& stateHome = {});
    QString expand(const QString& logicalPath, QString* error = nullptr) const;
    bool isAllowedTarget(const QString& absolutePath) const;
};

struct FileRule {
    QString path;
    bool recursive = true;
    QStringList exclude;
};

struct Recipe {
    int schemaVersion = 1;
    QString id;
    QString displayName;
    QString version;
    QString wingetId;
    QStringList displayNamePatterns;
    QList<FileRule> files;
    QStringList registry;
};

class RecipeStore final {
public:
    static QList<Recipe> loadBuiltIn(QStringList* errors = nullptr);
    static QList<Recipe> loadDirectory(const QString& path, QStringList* errors = nullptr);
    static bool parse(const QByteArray& json, Recipe* recipe, QString* error = nullptr);
};

struct ScanResult {
    Recipe recipe;
    bool installed = false;
    int existingFileRules = 0;
    int existingRegistryRules = 0;
};

class StateLiftEngine final {
public:
    explicit StateLiftEngine(PathContext context);

    QList<ScanResult> scan(const QList<Recipe>& recipes, QString* error = nullptr) const;
    bool pack(const QString& outputPath, const QList<Recipe>& recipes,
              const QStringList& selectedIds, const QByteArray& password,
              QJsonObject* summary = nullptr, QString* error = nullptr) const;
    bool inspect(const QString& packPath, const QByteArray& password,
                 QJsonObject* manifest, QString* error = nullptr) const;
    bool previewRestore(const QString& packPath, const QByteArray& password,
                        QJsonArray* changes, QString* error = nullptr) const;
    bool restore(const QString& packPath, const QByteArray& password,
                 bool installApps, QString* sessionId = nullptr,
                 QString* error = nullptr) const;
    bool rollback(const QString& sessionId, QString* error = nullptr) const;
    QStringList rollbackSessions() const;

private:
    PathContext context_;
};

QString humanBytes(qint64 bytes);

} // namespace statelift
