import { GoogleGenerativeAI } from "@google/generative-ai";
import bcrypt from 'bcrypt';
import dotenv from 'dotenv';
import jwt from 'jsonwebtoken';
import otpGenerator from 'otp-generator';
import UserModel from '../model/user.model.js';
import ENV from '../router/config.js';

dotenv.config();
    const genAI = new GoogleGenerativeAI(process.env.GOOGLE_API_KEY);
    
    // ---------- Helper: Safe JSON extractor ----------
    function extractJson(text) {
      const match = text.match(/\{[\s\S]*\}/);
      if (!match) return null;
      try {
        return JSON.parse(match[0]);
      } catch (err) {
        return null;
      }
    }
/** POST: http://localhost:8080/api/register
 * @param : {
  "username" : "example123",
  "password" : "admin123",
  "email": "example@gmail.com",
  "firstName" : "bill",
  "lastName": "william",
  "mobile": 8009860560,
  "address" : "Apt. 556, Kulas Light, Gwenborough",
  "profile": ""
}
*/


/** middleware for verify user */
export async function verifyUser(req, res, next){
    try {
        
        const { username } = req.method == "GET" ? req.query : req.body;

        // check the user existance
        let exist = await UserModel.findOne({ username });
        if(!exist) return res.status(404).send({ error : "Can't find User!"});
        next();

    } catch (error) {
        return res.status(404).send({ error: "Authentication Error"});
    }
}

export async function register(req, res) {
    try {
        const { username, password,  email } = req.body;

        // Check if the username already exists
        const existingUsername = await UserModel.findOne({ username });
        if (existingUsername) {
            return res.status(400).send({ error: "Please use a unique username" });
        }

        // Check if the email already exists
        const existingEmail = await UserModel.findOne({ email });
        if (existingEmail) {
            return res.status(400).send({ error: "Please use a unique email" });
        }

        // Hash the password
        if (!password) {
            return res.status(400).send({ error: "Password is required" });
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        // Create a new user
        const user = new UserModel({
            username,
            password: hashedPassword,
            email,
        });

        // Save the user to the database
        await user.save();

        return res.status(201).send({ msg: "User registered successfully" });
    } catch (error) {
        return res.status(500).send({ error: error.message || "Internal Server Error" });
    }
}

/** GET: http://localhost:8080/api/user/example123 */
export async function login(req, res) {
    const { username, password } = req.body;

    try {
        const user = await UserModel.findOne({ username });
        if (!user) {
            return res.status(404).send({ error: "Username not Found" });
        }

        const passwordCheck = await bcrypt.compare(password, user.password);
        if (!passwordCheck) {
            return res.status(400).send({ error: "Incorrect Password" });
        } 

        // Create JWT token
        const token = jwt.sign({
            userId: user._id,
            username: user.username
        }, ENV.jwt_secret, { expiresIn: "24h" });

        return res.status(200).send({
            msg: "Login Successful!",
            username: user.username,
            token
        });
    } catch (error) {
        return res.status(500).send({ error });
    }
}
export async function getUser(req, res) {
    const { username } = req.params;

    try {
        if (!username) {
            return res.status(400).send({ error: "Invalid Username" });
        }

        const user = await UserModel.findOne({ username });
        if (!user) {
            return res.status(404).send({ error: "Couldn't Find the User" });
        }

        // Remove password before sending
        const { password, ...rest } = user._doc;

        return res.status(200).send(rest);
    } catch (error) {
        return res.status(500).send({ error: error.message || "Server Error" });
    }
}


/** PUT: http://localhost:8080/api/updateuser 
 * @param: {
  "header" : "<token>"
}
body: {
    firstName: '',
    address : '',
    profile : ''
}
*/
export async function updateUser(req, res) {
    try {
        const { userId } = req.user;

        if (userId) {
            const body = req.body;

            // update the data
            const data = await UserModel.updateOne({ _id: userId }, body);
            return res.status(201).send({ msg: "Record Updated...!" },data);

        } else {
            return res.status(401).send({ error: "User Not Found...!" });
        }

    } catch (error) {
        return res.status(401).send({ error });
    }
}

/** GET: http://localhost:8080/api/generateOTP */
export async function generateOTP(req,res){
    req.app.locals.OTP = await otpGenerator.generate(6, { lowerCaseAlphabets: false, upperCaseAlphabets: false, specialChars: false})
    res.status(201).send({ code: req.app.locals.OTP })
}

export async function verifyOTP(req,res){
    const { code } = req.query;
    if(parseInt(req.app.locals.OTP) === parseInt(code)){
        req.app.locals.OTP = null; // reset the OTP value
        req.app.locals.resetSession = true; // start session for reset password
        return res.status(201).send({ msg: 'Verify Successsfully!'})
    }
    return res.status(400).send({ error: "Invalid OTP"});
}

// successfully redirect user when OTP is valid
/** GET: http://localhost:8080/api/createResetSession */
export async function createResetSession(req,res){
   if(req.app.locals.resetSession){
        return res.status(201).send({ flag : req.app.locals.resetSession})
   }
   return res.status(440).send({error : "Session expired!"})
}

export async function resetPassword(req, res) {
    try {
        // Check for reset session validity
        if (!req.app.locals.resetSession) {
            return res.status(440).send({ error: "Session expired!" });
        }

        const { username, password } = req.body;

        try {
            // Find the user by username
            const user = await UserModel.findOne({ username });
            if (!user) {
                return res.status(404).send({ error: "Username not found" });
            }

            // Hash the new password
            const hashedPassword = await bcrypt.hash(password, 10);

            // Update the user's password
            const updatedUser = await UserModel.updateOne(
                { username: user.username },
                { password: hashedPassword }
            );

            // Reset the session
            req.app.locals.resetSession = false;

            return res.status(201).send({ msg: "Record updated!" });
        } catch (error) {
            return res.status(500).send({ error: "An error occurred during the update" });
        }
    } catch (error) {
        return res.status(401).send({ error: "Unauthorized" });
    }
}
export async function symptomSetsRoute(req, res) {
  try {
    const { complaint } = req.body;

    if (!complaint) {
      return res.status(400).json({ error: "Complaint is required" });
    }

    const model = genAI.getGenerativeModel({ model: "gemini-2.5-flash-lite" });

    const prompt = `
You are a senior healthcare professional with 25 years of experience. 
You only provide medically-relevant information and structured diagnostic exploration. 

The patient says: "${complaint}"

Tasks:
1. Generate one set of possible symptoms (3–4 options) directly related to the patient's complaint.
2. Generate two additional sets containing professional follow-up questions a doctor would ask to clarify the situation (2–4 options per set).
3. Always ensure questions and options are medically relevant to the body system involved.
4. Never include unrelated conditions or questions.
5. If symptoms are potentially urgent, include options that can highlight severity.

⚠️ Important: Return ONLY valid JSON in the exact format below, no explanations or extra text:

{
  "symptom_sets": [
    { 
      "set": 1, 
      "question": "First question here", 
      "options": ["A. Option1", "B. Option2", "C. Option3","D. Option4"] 
    },
    { 
      "set": 2, 
      "question": "Second question here", 
      "options": ["A. Option1", "B. Option2","C. Option3","D. Option4"] 
    },
    { 
      "set": 3, 
      "question": "Third question here", 
      "options": ["A. Option1", "B. Option2", "C. Option3","D. Option4"] 
    }
  ]
}
`;

    const result = await model.generateContent(prompt);
    const text = result.response.text();

    let data;

    try {
      // First try your extractor
      data = extractJson(text);

      // If extractor fails, attempt direct parse
      if (!data) {
        data = JSON.parse(text);
      }
    } catch (parseErr) {
      console.error("❌ AI Response Parse Error:", text);
      return res
        .status(500)
        .json({ error: "AI response format error", raw: text });
    }

    return res.json(data);
  } catch (err) {
    console.error("❌ Error in /api/symptom-sets:", err);
    return res.status(500).json({ error: "Server error generating symptoms" });
  }
}

export  async  function diagnosis(req, res)  {
  try {
    const { selected_symptoms, input } = req.body;

    // Normalize input (ensure it's a string if provided)
    const patientInput = typeof input === "string" ? input.trim() : "";
    const symptoms = Array.isArray(selected_symptoms) ? selected_symptoms : [];

    // ❌ Remove the validation check that forces one to exist
    // ✅ Let the model handle empty values gracefully

    const model = genAI.getGenerativeModel({ model: "gemini-2.5-flash-lite" });

    const prompt = `
    The patient has provided the following information:
    - Selected symptoms: ${symptoms.length > 0 ? symptoms.join(", ") : "None"}
    - Input text: ${patientInput || "None"}

    Use whichever is available (selected_symptoms or input). 
    If both are provided, use both together. 
    If neither is provided, respond with:
    {
      "diagnosis": {
        "disease": "Insufficient data",
        "confidence": "Low",
        "recommendation": {
          "action": "See a doctor",
          "reason": "No symptoms or input provided, cannot determine disease."
        }
      }
    }

    Predict only ONE most likely disease when data is available.

    Return JSON ONLY in this format, no explanations or extra text:
    {
      "diagnosis": {
        "disease": "Disease Name",
        "confidence": "High/Medium/Low",
        "recommendation": {
          "action": "See a doctor / Pharmacist / Self-care",
          "reason": "Explain why this action is recommended"
        }
      }
    }
    `;
    

    const result = await model.generateContent(prompt);
    const text = result.response.text();

    let parsed;
try {
  // Clean up code fences and trim
  const cleaned = text
    .replace(/```json/g, "")
    .replace(/```/g, "")
    .trim();

  parsed = JSON.parse(cleaned);
} catch (err) {
  return res.status(500).json({ error: "Model returned invalid JSON", raw: text });
}


    res.json(parsed);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error", details: err.message });
  }
};
