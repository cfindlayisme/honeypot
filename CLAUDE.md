# Points to consider
- You need to consider localization, and add in accordingly
- Unit tests checking possible exploitable patterns NEED to exist for all added features
- docs/* need to be updated when applicable code is changed
- Avoid git add . or similar all-encomposing git adds. We may have some files not yet ignored we don't want to commit
- This is a prod facing honeypot. It's going to have some attempting to exploit it. We need to make sure to test guardrails very well