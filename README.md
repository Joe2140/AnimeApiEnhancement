AnimeGIF Documentation
Joesil Mosquiza
API_ENHANCEMENT

1. Overview
This document covers all fixes, improvements, and system changes made to the AnimeGIF project.
The entire system is now fully contained in index.php only, including HTML, CSS, JavaScript, AI logic, and backend processing.
Major Update (System Behavior Change)
•	The project no longer uses separate JS files 
•	All logic is now centralized inside index.php 
•	AI chat currently does not retain messages after page refresh

2. AI Chat Bot System
Current Issue
•	Chat messages disappear when the page is refreshed 
•	No conversation history is preserved 
Root Cause
•	Chat data is only stored temporarily in the browser 
•	No persistent storage system is currently active for chat history 
Current AI Design
•	Uses a rule-based response system 
•	Responds using keyword and pattern matching 
•	No external API dependency 
•	Fully offline logic 

System Limitation
•	Conversations are session-based only 
•	Refreshing the page clears all chat data
3. New Enhancements Added
Session Time Feature (NEW)
•	Tracks how long a user stays on the website 
•	Helps monitor user activity duration 
•	Improves engagement tracking and analytics

Current Category Display (NEW)
•	Displays the currently selected or active category 
•	Updates based on user interaction (search, click, random actions) 
•	Used for UI tracking only 

Refresh Feature Behavior (NEW – UI ENHANCEMENT)
•	Improves interface behavior after page refresh 
•	Restores layout consistency 
•	Ensures UI elements remain properly loaded 
•	Does not restore chat history (still session-based)

4. Login & Security System
Previous Issue
•	Login table was missing required columns 
•	System caused SQL errors during login attempts 

Additional Issue (Not Yet Fixed)
•	Forgot Password feature is still not functioning 
•	Password recovery flow may fail or not update correctly in some cases 
•	Some user validation checks are incomplete or inconsistent 

Root Cause
•	Missing or incomplete logic in password reset process 
•	Weak validation between user identity verification and password update 
•	Possible mismatch in database update conditions 

Fix Applied (Partial)
•	Login database structure has been fully corrected 
•	Brute-force protection system is now working properly 
•	Login attempt tracking and security logging are functional 

Summary of Changes
✔ Rule-based AI system implemented
✔ Session time tracking added
✔ Current category display added (UI feature only)
✔ Refresh handling improved
✔ Overall interface responsiveness improved

