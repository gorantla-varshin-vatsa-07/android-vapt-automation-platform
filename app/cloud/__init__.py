"""Cloud deployment mode: Firestore records, private Cloud Storage objects, Firebase Authentication.

Nothing in here contains analysis logic. The analysis engine, rule engine, findings lifecycle and
report generator are the same modules local mode uses; this package only provides alternative
implementations of the persistence/storage interfaces (repositories, file storage, report store)
and the authentication layer. Google libraries are imported lazily so local mode never needs them.
"""
