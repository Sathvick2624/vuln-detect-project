# Security scan: FAIL

Model: SVM (RBF) | threshold 0.5 | 25 of 468 files flagged | 389 to review

| Risk | Level | File | What the file contains |
|---|---|---|---|
| 1.000 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/EncodingAssignment.java | uses Math.random / java.util.Random, stores value in session |
| 1.000 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java | uses Math.random / java.util.Random |
| 0.999 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java | stores value in session |
| 0.999 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xxe/Ping.java | file access built in code |
| 0.999 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionAdvancedBlindArticle.java | SQL execution call |
| 0.999 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/challenge7/PasswordResetLink.java | uses Math.random / java.util.Random |
| 0.999 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/timing/InsecureHmacValidator.java | uses Math.random / java.util.Random |
| 0.997 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson2.java | SQL execution call |
| 0.996 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java | SQL execution call |
| 0.996 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/controller/StartLesson.java | stores value in session |
| 0.992 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/mitigation/Servers.java | SQL execution call |
| 0.992 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java | uses Math.random / java.util.Random |
| 0.985 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson4.java | SQL execution call |
| 0.985 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson3.java | SQL execution call |
| 0.983 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/Flag.java | - |
| 0.983 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/challenge2/ChainedXmlService.java | stores value in session |
| 0.983 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/lessons/LessonName.java | - |
| 0.981 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/users/UserValidator.java | - |
| 0.981 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/insecurelogin/InsecureLoginTask.java | - |
| 0.980 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/controller/Welcome.java | stores value in session |
| 0.979 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/i18n/Messages.java | - |
| 0.979 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/massassignment/ProfileForm.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/challenge1/Challenge1.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/challenge2/Challenge2.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Challenge5.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/challenge7/Challenge7.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/challenge8/Challenge8.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/ChallengeIntro.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cia/CIA.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScripting.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/httpbasics/HttpBasics.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/httpproxies/HttpProxies.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/lessontemplate/LessonTemplate.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofing.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjection.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/webgoatintroduction/WebGoatIntroduction.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xxe/XXE.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/chromedevtools/ChromeDevTools.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/idor/IDOR.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/ssrf/SSRF.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/csrf/CSRF.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionAdvanced.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xss/stored/CrossSiteScriptingStored.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/htmltampering/HtmlTampering.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/Cryptography.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/commandinjection/CommandInjection.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/webwolfintroduction/WebWolfIntroduction.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/webauthn/WebAuthn.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xss/mitigation/CrossSiteScriptingMitigation.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/mitigation/SqlInjectionMitigations.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/timing/TimingAttacks.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/pathtraversal/PathTraversal.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/promptinjection/PromptInjection.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/authbypass/AuthBypass.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/bypassrestrictions/BypassRestrictions.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/jwt/JWT.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookie.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/insecurelogin/InsecureLogin.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirect.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/hijacksession/HijackSession.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/massassignment/MassAssignment.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/passwordreset/PasswordReset.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/postquantum/PostQuantumMigrations.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/securepasswords/SecurePasswords.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/hiddeninstructions/HiddenInstructions.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserialization.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/mcpconfigtrust/McpConfigTrust.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/audienceconfusion/AudienceConfusion.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/fileidentity/FileIdentity.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/greenbuild/GreenBuildOpenDoor.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/supportsaid/SupportSaidItsFine.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponents.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/invoicelink/InvoiceLinkCantChange.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/httpparameterpollution/HttpParameterPollution.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/securitymisconfiguration/SecurityMisconfiguration.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/clientsidefiltering/ClientSideFiltering.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/passwordstorage/PasswordStorage.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/passwordreset/TriedQuestions.java | - |
| 0.978 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/webwolf/user/UserService.java | - |
| 0.976 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java | - |
| 0.975 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/session/LabelDebugger.java | - |
| 0.974 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/users/AssignmentProgress.java | - |
| 0.974 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/Authentication.java | - |
| 0.974 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xxe/User.java | - |
| 0.973 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/commandinjection/CommandInjectionSafetyService.java | - |
| 0.973 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/invoicelink/InvoiceSpotItAssignment.java | - |
| 0.973 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/mailbox/Email.java | - |
| 0.972 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/supportsaid/SpotItAssignment.java | - |
| 0.970 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java | - |
| 0.970 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/lessons/Hint.java | - |
| 0.970 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/assignments/AttackResultMessageResponseBodyAdvice.java | - |
| 0.969 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/XOREncodingAssignment.java | - |
| 0.969 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/webwolf/WebWolf.java | - |
| 0.968 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/passwordstorage/Stage1HashAssignment.java | - |
| 0.968 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/passwordstorage/Stage5DisclosureAssignment.java | - |
| 0.968 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/service/HintService.java | - |
| 0.967 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/htmltampering/HtmlTamperingTask.java | - |
| 0.967 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/webwolf/jwt/JWTController.java | - |
| 0.967 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/asciidoc/WebGoatTmpDirMacro.java | - |
| 0.967 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/WebWolfRedirect.java | - |
| 0.966 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/fileidentity/FileIdentityException.java | - |
| 0.966 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/csrf/CSRFLogin.java | - |
| 0.966 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/passwordstorage/Stage4PepperAssignment.java | - |
| 0.966 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java | - |
| 0.966 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/service/EnvironmentService.java | - |
| 0.966 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/users/RegistrationController.java | - |
| 0.966 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/timing/TimingAttackMitigationAssignment.java | - |
| 0.965 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/i18n/Language.java | - |
| 0.965 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/promptinjection/PromptInjectionTask2.java | - |
| 0.965 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/passwordstorage/Stage2SaltAssignment.java | - |
| 0.964 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/fileidentity/FileIdentityAuditLog.java | - |
| 0.964 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/clientsidefiltering/ClientSideFilteringFreeAssignment.java | - |
| 0.964 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/bypassrestrictions/BypassRestrictionsFieldRestrictions.java | - |
| 0.964 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACHiddenMenus.java | - |
| 0.964 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/HammerHead.java | - |
| 0.964 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/events/ShellEvent.java | - |
| 0.964 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/WebGoat.java | file access built in code |
| 0.963 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/ProxyAutoConfigController.java | - |
| 0.963 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/asciidoc/EnvironmentExposure.java | - |
| 0.963 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/challenge2/Assignment2.java | - |
| 0.963 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/jwt/JWTQuiz.java | - |
| 0.963 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cia/CIAQuiz.java | - |
| 0.962 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/webauthn/WebAuthnQuiz.java | - |
| 0.962 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/lessontemplate/SampleQuiz.java | - |
| 0.962 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectSecureController.java | - |
| 0.962 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/httpbasics/HttpBasicsQuiz.java | - |
| 0.962 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionQuiz.java | - |
| 0.962 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/hiddeninstructions/HiddenInstructionsTask1.java | - |
| 0.962 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/hiddeninstructions/HiddenInstructionsTask2.java | - |
| 0.962 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingQuiz.java | - |
| 0.962 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/greenbuild/GreenBuildQuiz.java | - |
| 0.962 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xxe/CommentsEndpoint.java | - |
| 0.962 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/postquantum/PostQuantumQuiz.java | - |
| 0.962 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/invoicelink/InvoiceLinkQuiz.java | - |
| 0.962 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/supportsaid/SupportSaidQuiz.java | - |
| 0.962 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/fileidentity/FileIdentityQuiz.java | - |
| 0.962 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectQuiz.java | - |
| 0.962 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/massassignment/MassAssignmentQuiz.java | - |
| 0.961 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/mcpconfigtrust/McpConfigTrustQuiz.java | - |
| 0.961 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/promptinjection/PromptInjectionQuiz.java | - |
| 0.961 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/service/SessionService.java | - |
| 0.961 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/tracks/Track.java | - |
| 0.961 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/audienceconfusion/AudienceConfusionQuiz.java | - |
| 0.960 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/hiddeninstructions/HiddenInstructionsQuiz.java | - |
| 0.960 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/users/UserProgressUpdater.java | - |
| 0.960 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/Flags.java | - |
| 0.960 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/asciidoc/WebGoatVersionMacro.java | - |
| 0.960 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/asciidoc/OperatingSystemMacro.java | - |
| 0.960 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/events/ShellEventsController.java | - |
| 0.959 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/mcpconfigtrust/McpConfigTrustTask1.java | - |
| 0.959 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/asciidoc/UsernameMacro.java | - |
| 0.959 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/hiddeninstructions/SkillShelfController.java | - |
| 0.958 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/csrf/CSRFConfirmFlag1.java | - |
| 0.958 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/webwolf/FileUploadExceptionAdvice.java | - |
| 0.957 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/commandinjection/CommandInjectionTask3Flag.java | - |
| 0.956 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/greenbuild/ExploitAssignment.java | - |
| 0.956 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/challenge2/NorthstarEndpoints.java | - |
| 0.956 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/commandinjection/CommandInjectionTask4Key.java | - |
| 0.955 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/timing/TimingAttackFirstByteAssignment.java | - |
| 0.955 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/invoicelink/EnumerationAssignment.java | - |
| 0.955 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/timing/TimingAttackTagAssignment.java | - |
| 0.954 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/massassignment/MassAssignmentAccounts.java | - |
| 0.954 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/timing/TimingAttackNoiseAssignment.java | - |
| 0.954 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/postquantum/PostQuantumInventoryAssignment.java | - |
| 0.953 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/mitigation/SqlOnlyInputValidation.java | - |
| 0.952 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/lessontemplate/SampleAttack.java | - |
| 0.951 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/clientsidefiltering/ShopEndpoint.java | - |
| 0.951 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/lessons/Category.java | - |
| 0.951 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/securitymisconfiguration/DefaultCredentialsTask.java | - |
| 0.949 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/DatabaseConfiguration.java | - |
| 0.949 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/webwolf/files/UploadedFile.java | - |
| 0.947 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java | SQL execution call |
| 0.947 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/jwt/votes/Vote.java | - |
| 0.947 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/challenge7/Assignment7.java | - |
| 0.947 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/promptinjection/PromptInjectionTask1.java | - |
| 0.946 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson1.java | - |
| 0.946 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/greenbuild/ReviewAssignment.java | - |
| 0.946 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/jwt/JWTDecodeEndpoint.java | - |
| 0.944 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/httpparameterpollution/ParameterPollutionMitigation.java | - |
| 0.944 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java | - |
| 0.941 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/httpparameterpollution/ParameterPollutionTransfer.java | - |
| 0.940 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/webwolf/user/WebWolfUser.java | - |
| 0.940 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/assignments/AssignmentEndpoint.java | - |
| 0.939 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/idor/IDORDiffAttributes.java | - |
| 0.939 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/passwordstorage/Stage3Argon2Assignment.java | - |
| 0.939 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/server/ParentConfig.java | - |
| 0.938 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/SolutionConstants.java | - |
| 0.938 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/assignments/TrackedMapping.java | - |
| 0.938 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/lessons/LessonMenuItemType.java | - |
| 0.937 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/jwt/votes/Views.java | - |
| 0.937 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/chromedevtools/NetworkDummy.java | - |
| 0.937 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/AuthenticationProvider.java | - |
| 0.937 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/httpbasics/HttpBasicsForm.java | - |
| 0.936 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/webwolf/user/UserRepository.java | - |
| 0.936 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/users/UserProgressRepository.java | - |
| 0.936 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xss/stored/StoredCrossSiteScriptingVerifier.java | - |
| 0.936 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/service/LessonProgressService.java | - |
| 0.936 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/CurrentUser.java | - |
| 0.935 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/service/RestartLessonService.java | - |
| 0.935 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/assignments/AssignmentHints.java | - |
| 0.935 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/lessons/Initializable.java | - |
| 0.935 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/httpproxies/HttpBasicsInterceptRequest.java | - |
| 0.934 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/fileidentity/FileIdentityRequests.java | - |
| 0.934 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/users/UserSession.java | - |
| 0.934 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/CurrentUsername.java | - |
| 0.934 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/passwordreset/resetlink/PasswordChangeForm.java | - |
| 0.934 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/mailbox/MailboxRepository.java | - |
| 0.933 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/webgoatintroduction/Email.java | - |
| 0.933 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/LessonResourceScanner.java | XPath query |
| 0.933 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/missingac/User.java | - |
| 0.933 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/users/UserRepository.java | - |
| 0.933 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/commandinjection/CommandInjectionTask3Search.java | LDAP query |
| 0.933 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/commandinjection/CommandInjectionTask4Search.java | LDAP query |
| 0.933 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/webwolf/files/UploadedFileRepository.java | - |
| 0.933 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/ContactImpl.java | - |
| 0.932 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/Email.java | - |
| 0.932 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/challenge2/InternalDiagnostic.java | - |
| 0.932 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/passwordreset/PasswordResetEmail.java | - |
| 0.932 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/lessons/Level.java | - |
| 0.931 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/lessons/LessonTags.java | - |
| 0.931 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/tracks/ImportedTrackRepository.java | - |
| 0.931 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xxe/Comment.java | - |
| 0.931 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xss/Comment.java | - |
| 0.930 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/report/ReportCardController.java | - |
| 0.930 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/lessons/AssignmentRepository.java | - |
| 0.930 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/lessons/LessonInfoModel.java | - |
| 0.929 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/csrf/Review.java | - |
| 0.929 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/postquantum/PostQuantumSigningKey.java | - |
| 0.929 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/asciidoc/WebWolfRootMacro.java | - |
| 0.929 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/postquantum/PostQuantumCodeRunner.java | - |
| 0.929 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/webwolf/requests/RecordedRequestRepository.java | - |
| 0.929 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/chromedevtools/NetworkLesson.java | - |
| 0.928 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/promptinjection/ReleaseNotesPage.java | - |
| 0.928 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/fileidentity/FileIdentityFiles.java | - |
| 0.928 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/fileidentity/FileIdentityStage3Assignment.java | - |
| 0.928 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/webwolf/requests/RecordedRequest.java | - |
| 0.925 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/users/LessonProgress.java | - |
| 0.925 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/users/UserForm.java | - |
| 0.924 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/SecureDefaultsAssignment.java | - |
| 0.921 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/postquantum/PostQuantumSigningAssignment.java | - |
| 0.921 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/lessons/Topic.java | - |
| 0.919 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/service/LessonInfoService.java | - |
| 0.919 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xss/DOMCrossSiteScriptingVerifier.java | - |
| 0.918 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5a.java | SQL execution call |
| 0.918 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/securitymisconfiguration/VerboseErrorTask.java | - |
| 0.917 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/timing/TimingAttackSupport.java | - |
| 0.916 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRemoveUserInput.java | SQL execution call |
| 0.915 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/lessons/Assignment.java | - |
| 0.915 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java | - |
| 0.913 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACYourHash.java | - |
| 0.909 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/massassignment/PetBuddyAccount.java | - |
| 0.908 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/audienceconfusion/BankState.java | - |
| 0.907 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/hiddeninstructions/HiddenInstructionsTask4.java | - |
| 0.907 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java | SQL execution call |
| 0.907 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/securitymisconfiguration/ActuatorExposureTask.java | - |
| 0.904 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACYourHashAdmin.java | - |
| 0.901 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/assignments/AttackResult.java | - |
| 0.899 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/AjaxAuthenticationEntryPoint.java | - |
| 0.895 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/lessons/LessonConnectionInvocationHandler.java | SQL execution call |
| 0.894 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/fileidentity/ToolPolicy.java | - |
| 0.891 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/hiddeninstructions/HiddenInstructionsState.java | - |
| 0.891 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/httpbasics/HttpBasicsExternal.java | uses Math.random / java.util.Random |
| 0.890 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java | uses Math.random / java.util.Random, MD5 hash, stores value in session |
| 0.887 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/timing/TimingAttackOracle.java | - |
| 0.884 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/service/LabelDebugService.java | - |
| 0.884 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java | SQL execution call |
| 0.884 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java | - |
| 0.881 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/postquantum/CryptoInventory.java | - |
| 0.880 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/invoicelink/FixTheTicketAssignment.java | - |
| 0.879 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/challenge2/FeedImportEndpoint.java | - |
| 0.879 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/users/UserProgress.java | - |
| 0.871 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java | - |
| 0.869 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/UserInterceptor.java | - |
| 0.867 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/challenge1/Assignment1.java | - |
| 0.866 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java | SQL execution call |
| 0.864 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/Contact.java | - |
| 0.861 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/service/LessonMenuService.java | - |
| 0.859 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/asciidoc/WebWolfMacro.java | - |
| 0.858 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/challenge2/Challenge2State.java | - |
| 0.853 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/httpbasics/HttpBasicsLesson.java | - |
| 0.850 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java | - |
| 0.846 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/webwolfintroduction/LandingAssignment.java | - |
| 0.845 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionChallenge.java | SQL execution call |
| 0.845 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/massassignment/DenylistBinder.java | - |
| 0.844 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/LessonDataSource.java | - |
| 0.838 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/session/LessonSession.java | - |
| 0.835 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/authbypass/VerifyAccount.java | - |
| 0.831 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/promptinjection/DescriptionVariant.java | - |
| 0.827 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java | SQL execution call |
| 0.818 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/assignments/AttackResultBuilder.java | - |
| 0.815 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/session/Course.java | - |
| 0.812 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/users/WebGoatUser.java | - |
| 0.812 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/events/ShellEvents.java | - |
| 0.810 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java | - |
| 0.810 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xss/stored/StoredXssComments.java | - |
| 0.809 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/users/DefaultUserInitializer.java | - |
| 0.809 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/missingac/MissingAccessControlUserRepository.java | SQL execution call |
| 0.809 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java | - |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/lessons/LessonMenuItem.java | - |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/postquantum/JcaEditor.java | - |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/webauthn/SecurityKeyCeremonyEndpoints.java | stores value in session |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/idor/IDORLogin.java | - |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/webauthn/VirtualAuthenticator.java | - |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/webauthn/WebAuthnSupport.java | - |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/promptinjection/InvoiceMcpController.java | - |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/csrf/CSRFGetFlag.java | uses Math.random / java.util.Random |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/fileidentity/FileIdentityWorkspace.java | - |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/commandinjection/CommandExecutionService.java | OS command execution |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/challenge7/MD5.java | file access built in code |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/webauthn/GoatBankCeremonyEndpoints.java | stores value in session |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/commandinjection/CommandInjectionTask5Service.java | SQL execution call |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/webauthn/WebAuthnLessonState.java | - |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/idor/UserProfile.java | - |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/users/AdminController.java | - |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/webauthn/Cbor.java | - |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/hiddeninstructions/SkillPolicyScenarios.java | - |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/passwordstorage/PasswordStorageService.java | - |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/invoicelink/InvoiceDesignAssignment.java | - |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/commandinjection/CommandInjectionCatService.java | file access built in code, XPath query |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/passwordreset/SecurityQuestionAssignment.java | - |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/hiddeninstructions/SkillMarkdown.java | XPath query |
| 0.806 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/mcpconfigtrust/ClientMcpController.java | XPath query |
| 0.805 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/csrf/ForgedReviews.java | - |
| 0.805 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/massassignment/MassAssignmentFixAssignment.java | - |
| 0.805 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/mcpconfigtrust/WorkbenchController.java | - |
| 0.805 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/tracks/TrackFile.java | XPath query |
| 0.804 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/audienceconfusion/ResourceServers.java | - |
| 0.804 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/commandinjection/CommandInjectionTask4Service.java | SQL execution call, file access built in code |
| 0.804 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/mcpconfigtrust/McpServer.java | XPath query |
| 0.803 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java | SQL execution call |
| 0.803 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/MvcConfiguration.java | - |
| 0.801 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/audienceconfusion/NotesApi.java | - |
| 0.801 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/users/UserService.java | SQL execution call |
| 0.799 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/hiddeninstructions/UnicodeInspector.java | - |
| 0.799 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/lessons/Lesson.java | - |
| 0.796 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/deserialization/SerializationHelper.java | - |
| 0.795 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java | - |
| 0.794 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/assignments/Quiz.java | - |
| 0.793 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/promptinjection/InvoiceTools.java | - |
| 0.793 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/promptinjection/InvoiceServerSettings.java | - |
| 0.793 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/hiddeninstructions/SkillPolicy.java | - |
| 0.792 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6b.java | SQL execution call |
| 0.792 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/audienceconfusion/BankConfigAssignment.java | - |
| 0.791 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/commandinjection/CommandInjectionTask3Service.java | SQL execution call, file access built in code |
| 0.790 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java | - |
| 0.789 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/massassignment/AccountView.java | - |
| 0.789 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xss/mitigation/CrossSiteScriptingLesson3.java | - |
| 0.784 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java | - |
| 0.775 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/hijacksession/HijackSessionAssignment.java | - |
| 0.774 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java | - |
| 0.773 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/passwordreset/QuestionsAssignment.java | - |
| 0.773 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/greenbuild/OwnAgentCheck.java | XPath query |
| 0.770 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/timing/TimingAttackSessionState.java | - |
| 0.769 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/invoicelink/InvoiceStore.java | - |
| 0.767 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java | - |
| 0.763 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5.java | SQL execution call |
| 0.763 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/ssrf/SSRFTask2.java | - |
| 0.762 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOwnProfile.java | - |
| 0.760 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/mcpconfigtrust/TrustPolicy.java | - |
| 0.758 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/webwolf/FileServer.java | - |
| 0.756 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/mitigation/SqlInjectionLesson10b.java | XPath query |
| 0.756 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/tracks/ImportedTrack.java | - |
| 0.756 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/clientsidefiltering/ClientSideFilteringAssignment.java | - |
| 0.756 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/lessons/CourseConfiguration.java | - |
| 0.755 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/promptinjection/InvoiceServerState.java | - |
| 0.753 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/postquantum/MlDsaChallenge.java | stores value in session |
| 0.753 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java | - |
| 0.752 | HIGH | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/massassignment/MassAssignmentStage1Assignment.java | - |
| 0.750 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/commandinjection/CommandInjectionSafetyGate.java | - |
| 0.740 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOwnProfileAltUrl.java | - |
| 0.738 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/passwordstorage/PasswordStorageDataController.java | - |
| 0.733 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/securepasswords/SecurePasswordsAssignment.java | - |
| 0.731 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/webwolf/requests/LandingPage.java | - |
| 0.730 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/server/StartWebGoat.java | - |
| 0.727 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/supportsaid/OwnAgentDiffCheck.java | XPath query |
| 0.724 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/tracks/TrackController.java | - |
| 0.723 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/massassignment/MassAssignmentStage2Assignment.java | - |
| 0.721 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/AsciiDoctorTemplateResolver.java | XPath query |
| 0.717 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/commandinjection/CommandInjectionTask5Evaluation.java | XPath query |
| 0.705 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java | file access built in code |
| 0.689 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/FlagController.java | - |
| 0.684 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/invoicelink/OwnAgentCheck.java | XPath query |
| 0.684 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/commandinjection/CommandInjectionTask1.java | - |
| 0.676 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/greenbuild/AgentPullRequest.java | - |
| 0.674 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/mcpconfigtrust/McpConfigTrustState.java | - |
| 0.671 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/KeyFileSystem.java | - |
| 0.670 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java | - |
| 0.662 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java | - |
| 0.662 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/invoicelink/AgentPullRequests.java | - |
| 0.658 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/webgoatintroduction/MailAssignment.java | - |
| 0.654 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/passwordreset/ResetLinkAssignment.java | - |
| 0.645 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/tracks/Tracks.java | - |
| 0.645 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/csrf/CSRFFeedback.java | - |
| 0.645 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/massassignment/MassAssignmentFixedProfile.java | - |
| 0.643 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/httpparameterpollution/ParameterPollutionObservation.java | - |
| 0.629 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderJKUEndpoint.java | - |
| 0.627 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java | - |
| 0.623 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xss/DOMCrossSiteScripting.java | - |
| 0.621 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/passwordreset/ResetLinkAssignmentForgotPassword.java | - |
| 0.618 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java | - |
| 0.615 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/supportsaid/DefenseInDepthAssignment.java | - |
| 0.606 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/service/LabelService.java | - |
| 0.606 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/clientsidefiltering/Salaries.java | file access built in code, XPath query |
| 0.605 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/supportsaid/AgentPullRequests.java | - |
| 0.588 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/webwolf/requests/WebWolfTraceRepository.java | - |
| 0.584 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson6a.java | XPath query |
| 0.583 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java | file access built in code |
| 0.579 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/challenge1/ImageServlet.java | uses Math.random / java.util.Random |
| 0.553 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/assignments/LessonTrackerInterceptor.java | - |
| 0.533 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/greenbuild/PetBuddyShop.java | - |
| 0.523 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/supportsaid/ShipItAssignment.java | - |
| 0.519 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/securitymisconfiguration/ConfigHardeningTask.java | - |
| 0.517 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/webwolf/requests/Requests.java | - |
| 0.511 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/mitigation/SqlInjectionLesson13.java | SQL execution call |
| 0.497 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/supportsaid/KibblePayShop.java | - |
| 0.491 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java | SQL execution call |
| 0.480 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionChallengeLogin.java | SQL execution call |
| 0.479 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDPathTraversalEndpoint.java | - |
| 0.471 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java | file access built in code |
| 0.471 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java | - |
| 0.461 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/webwolf/jwt/JWTToken.java | - |
| 0.454 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/massassignment/MassAssignmentTestAssignment.java | - |
| 0.439 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java | SQL execution call |
| 0.438 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectTask1.java | - |
| 0.437 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/mitigation/SqlOnlyInputValidationOnKeywords.java | - |
| 0.405 | MEDIUM | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectTask2.java | - |
| 0.391 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/challenge2/ChainedFetchService.java | - |
| 0.387 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/hiddeninstructions/SkillCatalog.java | - |
| 0.385 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/mcpconfigtrust/WorkbenchFixture.java | - |
| 0.383 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/fileidentity/FileIdentityStage2Assignment.java | - |
| 0.380 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/greenbuild/MergeGuard.java | - |
| 0.378 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/i18n/PluginMessages.java | - |
| 0.361 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java | file access built in code |
| 0.357 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/ssrf/SSRFTask1.java | - |
| 0.353 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/commandinjection/CommandInjectionTask2.java | SQL execution call |
| 0.346 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/service/LabelPlaceholders.java | - |
| 0.344 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectMitigationCheck.java | - |
| 0.334 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/passwordreset/SimpleMailAssignment.java | - |
| 0.331 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/audienceconfusion/BankAccountAssignment.java | - |
| 0.330 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/LessonTemplateResolver.java | - |
| 0.311 | LOW | ../realtest/WebGoat/src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java | OS command execution |
| 0.286 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/mcpconfigtrust/McpConfigTrustTask3.java | - |
| 0.285 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/fileidentity/FileIdentityIntroAssignment.java | - |
| 0.276 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xss/mitigation/CrossSiteScriptingLesson4.java | file access built in code |
| 0.275 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionAdvancedBlind.java | SQL execution call |
| 0.248 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/audienceconfusion/MiniIdp.java | - |
| 0.241 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java | - |
| 0.221 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/container/tracks/TrackAdminController.java | - |
| 0.181 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/mitigation/SqlInjectionLesson10a.java | - |
| 0.170 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/supportsaid/MergeGate.java | - |
| 0.156 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/challenge8/Assignment8.java | - |
| 0.129 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/bypassrestrictions/BypassRestrictionsFrontendValidation.java | - |
| 0.121 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/fileidentity/FileIdentityStage1Assignment.java | - |
| 0.108 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/audienceconfusion/BankTransferAssignment.java | - |
| 0.103 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/hiddeninstructions/HiddenInstructionsTask3.java | - |
| 0.074 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectTask4.java | - |
| 0.073 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/hiddeninstructions/SkillReview.java | XPath query |
| 0.071 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java | XPath query |
| 0.064 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectTask3.java | - |
| 0.064 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/webauthn/WebAuthnRegistrationAssignment.java | - |
| 0.055 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/webauthn/WebAuthnSecurityKeyAssignment.java | - |
| 0.054 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/webauthn/WebAuthnAuthenticationAssignment.java | - |
| 0.040 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/mcpconfigtrust/McpConfigTrustTask2.java | - |
| 0.033 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java | - |
| 0.024 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/greenbuild/GuardAssignment.java | - |
| 0.018 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/mcpconfigtrust/Workbench.java | - |
| 0.011 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/supportsaid/MergeGateAssignment.java | - |
| 0.010 | LOW | ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/invoicelink/InvoiceDefenseInDepthAssignment.java | - |

## Where to look and how to fix

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/EncodingAssignment.java (risk 1.000, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 37 | predictable random number | Use java.security.SecureRandom for tokens and keys. |
| 39 | untrusted input reaches session store (via basicAuth) | Validate input against an allow-list before storing it in the session. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java (risk 1.000, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 11 | predictable random number | Use java.security.SecureRandom for tokens and keys. |
| 25 | predictable random number | Use java.security.SecureRandom for tokens and keys. |
| 56 | predictable random number | Use java.security.SecureRandom for tokens and keys. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/xxe/Ping.java (risk 0.999, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 35 | untrusted input reaches HTML output (via logLine) | Encode output first: ESAPI.encoder().encodeForHTML(value). |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionAdvancedBlindArticle.java (risk 0.999, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 35 | untrusted input reaches SQL query (via query) | Use a PreparedStatement with ? placeholders; never join input into SQL text. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/challenge7/PasswordResetLink.java (risk 0.999, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 15 | predictable random number | Use java.security.SecureRandom for tokens and keys. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/timing/InsecureHmacValidator.java (risk 0.999, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 7 | predictable random number | Use java.security.SecureRandom for tokens and keys. |
| 20 | predictable random number | Use java.security.SecureRandom for tokens and keys. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson2.java (risk 0.997, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 49 | untrusted input reaches SQL query (via query) | Use a PreparedStatement with ? placeholders; never join input into SQL text. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java (risk 0.996, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 44 | untrusted input reaches SQL query (via password_login, username_login) | Use a PreparedStatement with ? placeholders; never join input into SQL text. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/mitigation/Servers.java (risk 0.992, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 50 | untrusted input reaches SQL query (via column) | Use a PreparedStatement with ? placeholders; never join input into SQL text. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java (risk 0.992, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 38 | predictable random number | Use java.security.SecureRandom for tokens and keys. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson4.java (risk 0.985, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 46 | untrusted input reaches SQL query (via query) | Use a PreparedStatement with ? placeholders; never join input into SQL text. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson3.java (risk 0.985, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 47 | untrusted input reaches SQL query (via query) | Use a PreparedStatement with ? placeholders; never join input into SQL text. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java (risk 0.947, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 56 | untrusted input reaches SQL query (via query) | Use a PreparedStatement with ? placeholders; never join input into SQL text. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5a.java (risk 0.918, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 52 | untrusted input reaches SQL query (via query) | Use a PreparedStatement with ? placeholders; never join input into SQL text. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/httpbasics/HttpBasicsExternal.java (risk 0.891, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 35 | predictable random number | Use java.security.SecureRandom for tokens and keys. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java (risk 0.890, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 37 | predictable random number | Use java.security.SecureRandom for tokens and keys. |
| 39 | MD5 hash (broken) | Use SHA-256 or stronger (passwords: bcrypt or PBKDF2). |
| 55 | predictable random number | Use java.security.SecureRandom for tokens and keys. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java (risk 0.884, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 62 | untrusted input reaches SQL query (via query) | Use a PreparedStatement with ? placeholders; never join input into SQL text. |
| 142 | untrusted input reaches SQL query (via logQuery) | Use a PreparedStatement with ? placeholders; never join input into SQL text. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java (risk 0.866, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 65 | untrusted input reaches SQL query (via queryInjection) | Use a PreparedStatement with ? placeholders; never join input into SQL text. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionChallenge.java (risk 0.845, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 61 | untrusted input reaches SQL query (via checkUserQuery) | Use a PreparedStatement with ? placeholders; never join input into SQL text. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java (risk 0.827, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 72 | untrusted input reaches SQL query (via query) | Use a PreparedStatement with ? placeholders; never join input into SQL text. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/csrf/CSRFGetFlag.java (risk 0.806, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 39 | predictable random number | Use java.security.SecureRandom for tokens and keys. |
| 45 | predictable random number | Use java.security.SecureRandom for tokens and keys. |
| 56 | predictable random number | Use java.security.SecureRandom for tokens and keys. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/webauthn/GoatBankCeremonyEndpoints.java (risk 0.806, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 46 | untrusted input reaches session store (via challenge) | Validate input against an allow-list before storing it in the session. |
| 77 | untrusted input reaches session store (via challenge) | Validate input against an allow-list before storing it in the session. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java (risk 0.803, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 48 | untrusted input reaches SQL query (via queryString) | Use a PreparedStatement with ? placeholders; never join input into SQL text. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java (risk 0.705, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 101 | untrusted input reaches file path (via id) | Do not build paths from input; check getCanonicalPath() stays in a safe folder. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/challenges/challenge1/ImageServlet.java (risk 0.579, flagged)

| Line | Finding | Suggested fix |
|---|---|---|
| 21 | predictable random number | Use java.security.SecureRandom for tokens and keys. |

### ../realtest/WebGoat/src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java (risk 0.471)

| Line | Finding | Suggested fix |
|---|---|---|
| 79 | untrusted input reaches file path (via tmpZipDirectory) | Do not build paths from input; check getCanonicalPath() stays in a safe folder. |


The risk score is a model prediction, not proof. Flagged files need a human security review.
